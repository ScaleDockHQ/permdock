import { resolve } from "node:path";

import type { Policy } from "../../core/policy-types.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";

import { isRecord } from "../../core/compact.ts";
import { listPermissions } from "../../core/permission-registry.ts";
import {
  managingScopes,
  resolveScope,
  rootScope,
  scopeList,
} from "../../core/scopes.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { outFiles } from "../core/output-files.ts";
import { rel, sqlFiles } from "../files.ts";
import { betterSupabaseConfig } from "../project/better-supabase.ts";
import { reportFiles } from "../rls/report.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { filesOf } from "../shared/doctor-files.ts";
import {
  SqlSyntaxError,
  parseSqlFile,
  readPolicy,
  sqlCalls,
} from "../sql/ast.ts";
import { tableFor } from "../sql/compile.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import {
  idArrayHelper,
  loggedReadFunction,
  managedIdsForHelper,
  managedIdsHelper,
  managedRowsHelper,
  permittedForHelper,
  permittedIdsHelper,
} from "../sql/names.ts";
import { tableNames } from "../sql/tables.ts";
import { policyOf } from "./inputs.ts";

/**
 * Tables mapped in `rls.tables` to a resource in the tenant tree (not a
 * managing scope).
 */
function tenantTreeTables(
  policy: Policy,
  config: PermDockConfig,
): ReadonlySet<string> {
  const scopes = scopeList(policy.scopes);
  const tenantTree = new Set(
    scopes
      .filter((scope) => scope.manages === undefined)
      .map((scope) => scope.name),
  );
  const managing = new Set(managingScopes(scopes).map((scope) => scope.name));
  const permsByResource = new Map<string, Set<string>>();
  for (const leaf of listPermissions(policy.vocabulary.permissions)) {
    if (leaf.scope === undefined) continue;
    const set = permsByResource.get(leaf.resource) ?? new Set<string>();
    set.add(leaf.scope);
    permsByResource.set(leaf.resource, set);
  }
  for (const binding of policy.roles) {
    if (typeof binding.on !== "string") continue;
    for (const grant of binding.grants) {
      const resource = grant.permission.resource;
      const set = permsByResource.get(resource) ?? new Set<string>();
      set.add(binding.on);
      permsByResource.set(resource, set);
    }
  }
  const tables = tableNames(config.rls?.tables) ?? {};
  const out = new Set<string>();
  for (const entry of Object.values(config.rls?.manages ?? {})) {
    out.add(tableKey(qualifySqlTable(entry.table)));
  }
  for (const [resource, table] of Object.entries(tables)) {
    const entry = config.rls?.tables?.[resource];
    const permScopes = permsByResource.get(resource) ?? new Set<string>();
    const relScopes = new Set<string>();
    for (const relDef of Object.values(
      policy.resources.get(resource)?.relations ?? {},
    )) {
      if (
        typeof relDef === "object" &&
        "memberOf" in relDef &&
        relDef.memberOf !== undefined
      ) {
        const resolved = resolveScope(scopes, relDef.memberOf);
        if (resolved !== undefined) relScopes.add(resolved);
      }
    }
    const allScopes = new Set([...permScopes, ...relScopes]);
    const hasTenantScope = [...allScopes].some((scope) =>
      tenantTree.has(scope),
    );
    const hasManagingScope = [...allScopes].some((scope) =>
      managing.has(scope),
    );
    const entryScope =
      typeof entry === "object" &&
      entry !== null &&
      "scope" in entry &&
      typeof entry.scope === "string"
        ? resolveScope(scopes, entry.scope)
        : undefined;
    const isTenantEntry =
      typeof entry === "object" &&
      entry !== null &&
      ("follows" in entry ||
        ("tenantColumn" in entry && entry.tenantColumn !== undefined) ||
        (entryScope !== undefined && tenantTree.has(entryScope)));
    if ((hasTenantScope || isTenantEntry) && !hasManagingScope) {
      out.add(tableKey(qualifySqlTable(table)));
    }
  }
  return out;
}

/**
 * Helper names that must never appear in a policy on a tenant-tree table:
 * `managed_<root>_ids`, `managed_<root>_rows`, and any `permitted_<managing>_*`
 * helper for a managing scope.
 */
function forbiddenHelperNames(policy: Policy): ReadonlySet<string> {
  const scopes = scopeList(policy.scopes);
  const root = rootScope(scopes);
  const managing = managingScopes(scopes);
  if (root === undefined || managing.length === 0) {
    return new Set();
  }
  const names = new Set<string>([
    managedIdsHelper(root),
    managedIdsForHelper(root),
    managedRowsHelper(root),
  ]);
  for (const scope of managing) {
    names.add(permittedIdsHelper(scope.name));
    names.add(permittedForHelper(scope.name));
    names.add(`permitted_${scope.name}_ids_by_permission`);
    names.add(`permitted_${scope.name}_ids_by_permission_for`);
    names.add(idArrayHelper(scope.name));
  }
  return names;
}

function sqlPathsOf(input: DoctorInput): readonly string[] {
  if (input.files !== undefined) {
    const out = new Set<string>([
      ...sqlFiles(input.cwd, input.config.doctor?.migrations ?? MIGRATION_DIRS),
      ...(input.config.rls?.out === undefined
        ? []
        : [
            ...outFiles(input.config.rls.out).map((file) =>
              resolve(input.cwd, file),
            ),
            resolve(input.cwd, input.config.rls.out),
          ]),
    ]);
    return [...out].filter((file) => input.files?.exists(file) === true);
  }
  return reportFiles(input.cwd, input.config);
}

type ActivePolicy = {
  readonly table: string;
  readonly name: string;
  readonly file: string;
  readonly line: number;
  readonly calls: readonly string[];
};

function dropActivePolicies(
  node: Readonly<Record<string, unknown>>,
  active: Map<string, ActivePolicy>,
): void {
  if (node["removeType"] !== "OBJECT_POLICY") {
    return;
  }
  const objects = Array.isArray(node["objects"]) ? node["objects"] : [];
  for (const entry of objects) {
    const list = isRecord(entry) ? entry["List"] : undefined;
    const items =
      isRecord(list) && Array.isArray(list["items"]) ? list["items"] : [];
    const parts = items
      .map((item) =>
        isRecord(item) && isRecord(item["String"])
          ? item["String"]["sval"]
          : undefined,
      )
      .filter((item): item is string => typeof item === "string");
    if (parts.length < 2) {
      continue;
    }
    const policyName = parts.at(-1) ?? "";
    const tableName =
      parts.length >= 3
        ? `${parts[0] ?? "public"}.${parts[1] ?? ""}`
        : `public.${parts[0] ?? ""}`;
    active.delete(`${tableKey(tableName)}::${policyName}`);
  }
}

function compareForbidKeys(
  scopeName: string,
  kind: string,
  permdockKeys: readonly string[],
  bsbRaw: readonly string[] | undefined,
): DoctorFinding | undefined {
  if (bsbRaw === undefined) {
    if (permdockKeys.length === 0) {
      return undefined;
    }
    return {
      code: "PD156",
      severity: "warning",
      target: `scopes.${scopeName}.support`,
      message: `scope '${scopeName}' forbids [${permdockKeys.join(", ")}] for support session kind '${kind}', but blocks.impersonation.options.kinds.${kind} is not configured in better-supabase`,
      fix: `add kinds.${kind}.deny.permissions with [${permdockKeys.join(", ")}] to blocks.impersonation.options in better-supabase`,
    };
  }
  const bsbKeys = [...new Set(bsbRaw)].toSorted((a, b) => a.localeCompare(b));
  const onlyPermdock = permdockKeys.filter((key) => !bsbKeys.includes(key));
  const onlyBsb = bsbKeys.filter((key) => !permdockKeys.includes(key));
  if (onlyPermdock.length === 0 && onlyBsb.length === 0) {
    return undefined;
  }
  const parts: string[] = [];
  if (onlyPermdock.length > 0) {
    parts.push(`only in PermDock: ${onlyPermdock.join(", ")}`);
  }
  if (onlyBsb.length > 0) {
    parts.push(`only in better-supabase: ${onlyBsb.join(", ")}`);
  }
  return {
    code: "PD156",
    severity: "warning",
    target: `scopes.${scopeName}.support`,
    message: `scope '${scopeName}' support.forbid for kind '${kind}' differs from blocks.impersonation.options.kinds.${kind}.deny.permissions (${parts.join("; ")})`,
    fix: `keep scopes.${scopeName}.support.forbid and blocks.impersonation.options.kinds.${kind}.deny.permissions listing the same permission keys`,
  };
}

/**
 * PD155: fails when any active `CREATE POLICY` on a tenant-tree table (or the
 * `rls.manages` table) calls `managed_<root>_ids`, `managed_<root>_rows`, or
 * `permitted_<managing>_ids`.
 */
export async function pd155(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const forbidden = forbiddenHelperNames(policy);
  if (forbidden.size === 0) {
    return [];
  }
  const tenantTables = tenantTreeTables(policy, input.config);
  if (tenantTables.size === 0) {
    return [];
  }
  const files = filesOf(input);
  const paths = sqlPathsOf(input);
  const active = new Map<string, ActivePolicy>();
  for (const path of paths) {
    if (!files.exists(path)) {
      continue;
    }
    let nodes: Awaited<ReturnType<typeof parseSqlFile>>;
    try {
      nodes = await parseSqlFile(files.read(path));
    } catch (error) {
      if (error instanceof SqlSyntaxError) {
        continue;
      }
      throw error;
    }
    for (const node of nodes) {
      if (node.kind === "DropStmt") {
        dropActivePolicies(node.node, active);
        continue;
      }
      const pol = readPolicy(node);
      if (pol === undefined) {
        continue;
      }
      const qualified = tableKey(`${pol.schema}.${pol.table}`);
      if (!tenantTables.has(qualified)) {
        continue;
      }
      const calls = [...sqlCalls(pol.using), ...sqlCalls(pol.check)]
        .map((call) => (call.name.at(-1) ?? "").toLowerCase())
        .filter((name) => forbidden.has(name));
      const key = `${qualified}::${pol.name}`;
      if (calls.length === 0) {
        active.delete(key);
      } else {
        active.set(key, {
          table: qualified,
          name: pol.name,
          file: rel(input.cwd, path),
          line: node.line,
          calls: [...new Set(calls)],
        });
      }
    }
  }
  return [...active.values()].map((hit) => ({
    code: "PD155",
    severity: "error" as const,
    target: `${hit.table}:${hit.name}`,
    message: `policy ${hit.name} on tenant table ${hit.table} (${hit.file}:${String(hit.line)}) calls ${hit.calls.join(", ")}, which grants a managing-party member direct access to tenant rows without a tenant-bound support session`,
    fix: "remove the managing-scope or managed-tenant helper call from the tenant table policy; read tenant metadata through managed_<root>_rows and tenant data through a tenant-bound support session",
  }));
}

function bsbImpersonationDenyPermissions(
  bsbConfig: Record<string, unknown>,
  kind: string,
): readonly string[] | undefined {
  const blocks = bsbConfig["blocks"];
  if (!isRecord(blocks)) return undefined;
  const impersonation = blocks["impersonation"];
  if (!isRecord(impersonation)) return undefined;
  const options = impersonation["options"];
  if (!isRecord(options)) return undefined;
  const kinds = options["kinds"];
  if (!isRecord(kinds)) return undefined;
  const entry = kinds[kind];
  if (!isRecord(entry)) return undefined;
  const deny = entry["deny"];
  if (!isRecord(deny)) return [];
  const permissions = deny["permissions"];
  if (!Array.isArray(permissions)) return [];
  return permissions.filter((item): item is string => typeof item === "string");
}

function lookupOf(
  input: DoctorInput,
): Parameters<typeof betterSupabaseConfig>[0] {
  return {
    cwd: input.cwd,
    ...(input.files === undefined ? {} : { files: input.files }),
    ...(input.config.betterSupabase?.config === undefined
      ? {}
      : { path: input.config.betterSupabase.config }),
  };
}

/**
 * PD156 (warning):
 *
 * 1. A scope declares `support` or `rls.manages` is set, and `rls.supportSessions`
 *    is unset (so support-session liveness is not checked in SQL).
 * 2. With `rls.supportSessions: 'better-supabase'`, a scope's `support.forbid`
 *    keys differ from
 *    `blocks.impersonation.options.kinds.<kind>.deny.permissions`.
 */
export async function pd156(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const scopes = scopeList(policy.scopes);
  const supportScopes = scopes.filter((scope) => scope.support !== undefined);
  const hasManages = Object.keys(input.config.rls?.manages ?? {}).length > 0;
  const findings: DoctorFinding[] = [];
  if (
    (supportScopes.length > 0 || hasManages) &&
    input.config.rls?.supportSessions === undefined
  ) {
    findings.push({
      code: "PD156",
      severity: "warning",
      target: "rls.supportSessions",
      message:
        "policy declares managing-scope support or rls.manages, but rls.supportSessions is unset; SQL helpers will narrow by the JWT claim alone without verifying session liveness",
      fix: 'set rls.supportSessions to "better-supabase" or { table: "<sessions table>" } and run permdock rls generate',
    });
  }
  if (
    input.config.rls?.supportSessions === "better-supabase" &&
    supportScopes.length > 0
  ) {
    const bsb = await betterSupabaseConfig(lookupOf(input));
    if (bsb !== undefined) {
      for (const scope of supportScopes) {
        const support = scope.support;
        if (support === undefined) continue;
        const permdockKeys = [...new Set(support.forbid)].toSorted((a, b) =>
          a.localeCompare(b),
        );
        const mismatch = compareForbidKeys(
          scope.name,
          support.kind,
          permdockKeys,
          bsbImpersonationDenyPermissions(bsb, support.kind),
        );
        if (mismatch !== undefined) {
          findings.push(mismatch);
        }
      }
    }
  }
  return findings;
}

const CLIENT_ROLES = new Set(["authenticated", "anon", "public"]);

/**
 * PD160: a migration adds a permissive `select` (or `all`) policy for a client
 * role on the table of a resource that logs reads. Such a policy opens a read
 * path that `permdock_read_<resource>` never logs.
 */
export async function pd160(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const tables = tableNames(input.config.rls?.tables);
  const logged = new Map<string, string>();
  for (const node of policy.resources.values()) {
    if (node.audit !== undefined) {
      logged.set(
        tableKey(qualifySqlTable(tableFor(node.name, tables))),
        node.name,
      );
    }
  }
  if (logged.size === 0) {
    return [];
  }
  const files = filesOf(input);
  const active = new Map<
    string,
    ActivePolicy & { readonly resource: string }
  >();
  for (const path of sqlPathsOf(input)) {
    if (!files.exists(path)) {
      continue;
    }
    let nodes: Awaited<ReturnType<typeof parseSqlFile>>;
    try {
      nodes = await parseSqlFile(files.read(path));
    } catch (error) {
      if (error instanceof SqlSyntaxError) {
        continue;
      }
      throw error;
    }
    for (const node of nodes) {
      if (node.kind === "DropStmt") {
        dropActivePolicies(node.node, active);
        continue;
      }
      const found = readPolicy(node);
      if (found === undefined) {
        continue;
      }
      const table = tableKey(`${found.schema}.${found.table}`);
      const resource = logged.get(table);
      const key = `${table}::${found.name}`;
      if (
        resource === undefined ||
        !found.permissive ||
        (found.command !== "select" && found.command !== "all") ||
        !found.roles.some((role) => CLIENT_ROLES.has(role))
      ) {
        active.delete(key);
        continue;
      }
      active.set(key, {
        table,
        name: found.name,
        file: rel(input.cwd, path),
        line: node.line,
        calls: [],
        resource,
      });
    }
  }
  return [...active.values()].map((hit) => ({
    code: "PD160",
    severity: "error" as const,
    target: `${hit.table}:${hit.name}`,
    message: `policy ${hit.name} on ${hit.table} (${hit.file}:${String(hit.line)}) lets a client role select rows of ${hit.resource}, which logs reads: those reads never reach ${loggedReadFunction(hit.resource)} and leave no audit row`,
    fix: `drop the policy and read ${hit.resource} with rpc('${loggedReadFunction(hit.resource)}', { p_permission, p_ids, p_purpose })`,
  }));
}
