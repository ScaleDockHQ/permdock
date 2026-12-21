import type { Scope } from "../../core/scopes.ts";
import type { Policy } from "../../index.ts";
import type {
  SupabaseManifestMembership,
  SupabaseManifestRole,
  SupabaseManifestValue,
} from "../../supabase/manifest.ts";
import type { SqlMembershipSource } from "../../supabase/sources.ts";
import type {
  ResolvedRlsManages,
  ResolvedRlsPlans,
  ResolvedSupportSessions,
  RlsQualifierPlan,
  RlsSqlContext,
} from "../sql/context.ts";
import type { ResolvedNames } from "../sql/resolve-names.ts";
import type {
  PermDockConfig,
  RlsConfig,
  RlsMembershipTable,
  RlsMemberships,
  RlsMigrateConfig,
  RoleMap,
  RoleThrough,
} from "../types.ts";
import type {
  GenerateOptions,
  Refusal,
  RlsGenerateInput,
} from "./generate-options.ts";
import type { RbacAuthorizeMode } from "./rbac.ts";

import { scopeColumn, scopeMembershipTable } from "../../conditions/compile.ts";
import { renamedKeys } from "../../core/permission-registry.ts";
import { levelNames } from "../../core/policy.ts";
import {
  findScope,
  resolveScope,
  scopeChain,
  scopeList,
} from "../../core/scopes.ts";
import { SQL_IDENT, qualifySqlTable } from "../../core/sql.ts";
import { listPermissions } from "../../index.ts";
import { AUTHZ_TOPIC } from "../../supabase/authz-topic.ts";
import { supabaseTenantClaim } from "../../supabase/budget.ts";
import {
  AUTHZ_VERSION_TABLE,
  PERMDOCK_SCHEMA,
} from "../../supabase/sources.ts";
import { configError, describeError } from "../core/errors.ts";
import { checkSuspension } from "../sql/active.ts";
import { firstScopeType, scopeTypeOf } from "../sql/columns.ts";
import { parseMembershipsFlag } from "../sql/context.ts";
import { assignableRoles, roleNames } from "../sql/grants.ts";
import { quoteIdent, quoteTable } from "../sql/quote.ts";
import { resolveNames } from "../sql/resolve-names.ts";
import { customRolesOn } from "../sql/shared.ts";
import { membershipSourcesOf } from "../sql/sources.ts";
import {
  checkSharedTables,
  resolveVias,
  tableNames,
  tablelessResources,
} from "../sql/tables.ts";
import { AUTHZ_VERSION_BUMP } from "../supabase-hook/version.ts";
import { apiKeysPlan } from "./api-keys.ts";
import {
  approvalExcludeSelectors,
  hasApprovalExcludes,
} from "./approval-excludes.ts";
import { contactPlan } from "./contacts.ts";
import { customRoleSyncSql } from "./custom-role-sync.ts";
import { closureDepths, graphPlan } from "./graph.ts";
import { interactiveOnlyKeys } from "./interactive-only.ts";
import { MEMO_VERSION } from "./memo-generation.ts";
import { ownershipRules, unsatisfiedKinds } from "./ownership.ts";
import { resolvePlans } from "./plans.ts";
import { resolveAuthorize } from "./rbac.ts";
import { inheritTargets } from "./rows.ts";
import { resolveTenantAuthentication } from "./tenant-authentication.ts";
import {
  isTokenScopesSetting,
  tokenScopesPlan,
  unknownClientScope,
} from "./token-scopes.ts";

/**
 * The scopes an `rls.migrate` `role` helper names, so the RLS generator writes
 * their role-filtered member helper.
 */
function roleMemberScopesOf(migrate: RlsMigrateConfig | undefined): {
  readonly roleMemberScopes?: readonly string[];
} {
  const scopes = [
    ...new Set(
      Object.values(migrate?.helpers ?? {}).flatMap((helper) =>
        helper.form === "role" ? [helper.scope] : [],
      ),
    ),
  ].toSorted();
  return scopes.length === 0 ? {} : { roleMemberScopes: scopes };
}

function sameMap(
  left: Readonly<Record<string, string | null>>,
  right: Readonly<Record<string, string | null>>,
): boolean {
  const keys = Object.keys(left);
  return (
    keys.length === Object.keys(right).length &&
    keys.every((key) => left[key] === right[key])
  );
}

function sameRoleOne(
  mapped: string | RoleMap | RoleThrough,
  source: SupabaseManifestRole,
): boolean {
  if (!("column" in source)) {
    return false;
  }
  if (typeof mapped === "string") {
    return (
      source.column === mapped && !("through" in source) && !("map" in source)
    );
  }
  if ("map" in mapped) {
    return (
      source.column === mapped.column &&
      "map" in source &&
      sameMap(source.map, mapped.map)
    );
  }
  const [ref, id] = Object.entries(mapped.on)[0] ?? [];
  if (ref === undefined || id === undefined || !("through" in source)) {
    return false;
  }
  return (
    source.column === ref &&
    qualifySqlTable(source.through.table) === qualifySqlTable(mapped.through) &&
    source.through.id === id &&
    source.through.column === mapped.column &&
    source.through.on === undefined
  );
}

function isRoleList(
  role: RlsMembershipTable["role"],
): role is readonly (string | RoleMap | RoleThrough)[] {
  return Array.isArray(role);
}

function isManifestRoleList(
  role: SupabaseManifestMembership["role"],
): role is readonly SupabaseManifestRole[] {
  return Array.isArray(role);
}

function sameRole(
  mapped: RlsMembershipTable["role"],
  source: SupabaseManifestMembership["role"],
): boolean {
  if (isRoleList(mapped)) {
    return (
      isManifestRoleList(source) &&
      source.length === mapped.length &&
      mapped.every((role, index) => {
        const item = source[index];
        return item !== undefined && sameRoleOne(role, item);
      })
    );
  }
  return isManifestRoleList(source) ? false : sameRoleOne(mapped, source);
}

function sameVia(
  mapped: RlsMembershipTable["via"],
  source: SupabaseManifestValue | undefined,
): boolean {
  if (mapped === undefined) {
    return source === undefined;
  }
  if (source === undefined || typeof mapped === "string") {
    return false;
  }
  return "value" in source && source.value === mapped.value;
}

function sameSource(
  table: RlsMembershipTable,
  scope: string,
  scopes: readonly Scope[],
  source: SqlMembershipSource,
): boolean {
  const manifest = source.sql.manifest;
  const column = scopeColumn(table, scopes, scope);
  if (column === undefined) {
    return false;
  }
  if (
    qualifySqlTable(manifest.table) !== qualifySqlTable(table.table) ||
    manifest.user.column !== table.user ||
    "through" in manifest.user ||
    manifest.id.column !== column ||
    !("value" in manifest.scope) ||
    manifest.scope.value !== scope ||
    manifest.disabledAt?.column !== table.disabledAt ||
    manifest.expiresAt?.column !== table.expiresAt ||
    !sameVia(table.via, manifest.via) ||
    source.sql.stream?.guard !== undefined
  ) {
    return false;
  }
  for (const name of scopeChain(scopes, scope)) {
    if (name === scope) {
      continue;
    }
    const held = scopeColumn(table, scopes, name);
    const within = manifest.within;
    const sourceColumn =
      within !== undefined && "columns" in within
        ? within.columns[name]
        : undefined;
    if (held !== sourceColumn) {
      return false;
    }
  }
  return sameRole(table.role, manifest.role);
}

function claimsFirstFor(
  input: RlsGenerateInput,
  authorize: RbacAuthorizeMode,
  scopes: readonly Scope[],
  memberships: RlsMemberships | undefined,
): true | undefined {
  const hook = input.config.supabase?.hook;
  if (
    input.dialect !== "supabase" ||
    authorize !== "database" ||
    hook === undefined ||
    hook.version === false ||
    hook.suspension !== undefined ||
    hook.schema !== undefined
  ) {
    return undefined;
  }
  let mapped = false;
  for (const scope of scopes) {
    const table = scopeMembershipTable(memberships, scopes, scope.name);
    if (table === undefined) {
      continue;
    }
    mapped = true;
    const source = hook.memberships?.find(
      (item) => item.sql.scope === scope.name,
    );
    if (
      source === undefined ||
      !sameSource(table, scope.name, scopes, source)
    ) {
      return undefined;
    }
  }
  return mapped ? true : undefined;
}

export type GenerateContext = {
  readonly ctx: RlsSqlContext;
  readonly names: ResolvedNames;
  readonly graph: ReturnType<typeof graphPlan>;
  readonly ownership: ReturnType<typeof ownershipRules>;
  readonly schema: string;
  readonly authorize: RbacAuthorizeMode;
};

/** `rls.customRoleWrites.requires` as permission keys, or why it names none. */
function writeRequirement(
  policy: Policy,
  requires: "manageRoles" | readonly string[] | undefined,
): { readonly keys?: readonly string[]; readonly error?: string } {
  if (requires === undefined) {
    return {};
  }
  const leaves = listPermissions(policy.permissions);
  const keys =
    requires === "manageRoles"
      ? leaves
          .filter((leaf) => leaf.meta.manageRoles === true)
          .map((leaf) => leaf.key)
      : [...requires];
  if (keys.length === 0) {
    return {
      error:
        requires === "manageRoles"
          ? "rls.customRoleWrites.requires is 'manageRoles', but no permission declares meta.manageRoles"
          : "rls.customRoleWrites.requires names no permission",
    };
  }
  const known = new Set(leaves.map((leaf) => leaf.key));
  const unknown = keys.filter((key) => !known.has(key));
  if (unknown.length > 0) {
    return {
      error: `rls.customRoleWrites.requires names undeclared permissions: ${unknown.join(", ")}`,
    };
  }
  return { keys: [...new Set(keys)].toSorted() };
}

/** Declared role names, and those a tenant admin may compose into custom roles. */
function customRoleNames(
  policy: Policy,
  requires: readonly string[] | undefined,
): NonNullable<RlsSqlContext["customRoles"]> {
  const declared = [...roleNames(policy)].toSorted();
  const assignable = assignableRoles(policy);
  const renamed = renamedKeys(policy.vocabulary.permissions);
  const leaves = listPermissions(policy.permissions);
  const manage = leaves
    .filter((leaf) => leaf.meta.manageRoles === true)
    .map((leaf) => leaf.key);
  return {
    declared,
    assignable,
    ...(renamed.size === 0 ? {} : { renamed: Object.fromEntries(renamed) }),
    permissions: leaves.map((leaf) => leaf.key).toSorted(),
    ...(manage.length === 0 ? {} : { manage: manage.toSorted() }),
    ...(requires === undefined ? {} : { requires }),
    ...(policy.levels === undefined ? {} : { levels: true as const }),
    ...levelOrderOf(policy),
  };
}

/**
 * The qualified resources custom-role SQL compiles, each with its
 * `rls.qualifiers` table; a refusal for what this generator does not compile
 * yet. `undefined` when no resource declares a qualifier.
 */
function qualifierPlans(
  policy: Policy,
  rls: RlsConfig | undefined,
  authorize: "database" | "jwt",
):
  | { readonly plans?: readonly RlsQualifierPlan[] }
  | { readonly error: string } {
  const qualifiers = policy.qualifiers;
  if (qualifiers === undefined) {
    return {};
  }
  const names = Object.keys(qualifiers).toSorted();
  const which = names.map((name) => `'${name}'`).join(", ");
  if (authorize !== "database") {
    return {
      error: `resource ${which} declares a qualifier: qualified custom-role grants compile with rls.authorize 'database' only`,
    };
  }
  const custom = rls?.customRoles;
  if (typeof custom === "object" && custom.from !== undefined) {
    return {
      error: `resource ${which} declares a qualifier: rls.customRoles.from copies legacy role tables without a qualifier column; drop from or the qualifier`,
    };
  }
  if (rls?.customRoleWrites?.roles?.primaryKey !== undefined) {
    return {
      error: `resource ${which} declares a qualifier: the by-id writers (rls.customRoleWrites.roles.primaryKey) do not store qualifiers yet`,
    };
  }
  const plans: RlsQualifierPlan[] = [];
  for (const resource of names) {
    const values = rls?.qualifiers?.[resource];
    if (values === undefined) {
      return {
        error: `resource '${resource}' declares a qualifier: set rls.qualifiers.${resource} to the table of its values ({ table, column, tenant? })`,
      };
    }
    if (
      typeof values.table !== "string" ||
      !SQL_IDENT.test(values.column) ||
      (values.tenant !== undefined && !SQL_IDENT.test(values.tenant))
    ) {
      return {
        error: `rls.qualifiers.${resource} needs a table and plain column names`,
      };
    }
    plans.push({
      resource,
      field: qualifiers[resource] ?? "",
      permissions: listPermissions(policy.permissions)
        .filter(
          (leaf) => leaf.kind === "instance" && leaf.resource === resource,
        )
        .map((leaf) => leaf.key)
        .toSorted(),
      values,
    });
  }
  return { plans };
}

/** Declaration order of each ordered resource's levels, per permission key. */
function levelOrderOf(
  policy: Policy,
):
  | { readonly levelOrder: readonly (readonly [string, string, number])[] }
  | Record<string, never> {
  const rows: (readonly [string, string, number])[] = [];
  for (const leaf of listPermissions(policy.permissions)) {
    if (policy.orderedLevels?.includes(leaf.resource) !== true) {
      continue;
    }
    for (const [ord, name] of levelNames(policy, leaf.resource).entries()) {
      rows.push([leaf.key, name, ord]);
    }
  }
  return rows.length === 0 ? {} : { levelOrder: rows };
}

function skippedOwnershipTriggers(
  triggers: false | Readonly<Record<string, unknown>>,
  scopes: RlsSqlContext["scopes"],
): NonNullable<RlsSqlContext["skipOwnershipTriggers"]> {
  if (triggers === false) {
    return "all";
  }
  return Object.keys(triggers).map((key) => {
    const name = resolveScope(scopes, key);
    if (name === undefined) {
      throw configError(
        `PermDock CLI: rls.ownershipTriggers.${key} names a scope the policy does not declare`,
      );
    }
    return name;
  });
}

/**
 * `rls.seeds`, and `rls.staticGrants: 'ref'` as the `'view'` seeds mode that
 * reads the pinned policy bundle.
 */
function seedsContext(
  rls: PermDockConfig["rls"],
): Pick<RlsSqlContext, "seeds" | "staticGrants"> {
  if (rls?.staticGrants === undefined || rls.staticGrants === "inline") {
    return rls?.seeds === undefined ? {} : { seeds: rls.seeds };
  }
  if (rls.staticGrants !== "ref") {
    throw configError(
      `PermDock CLI: rls.staticGrants must be 'inline' or 'ref', got '${String(rls.staticGrants)}'`,
    );
  }
  if (rls.seeds === "function") {
    throw configError(
      "PermDock CLI: rls.staticGrants 'ref' needs role_permissions as a view, so it cannot combine with rls.seeds 'function'",
    );
  }
  return { seeds: "view", staticGrants: "ref" };
}

function resolveManages(
  manages: NonNullable<PermDockConfig["rls"]>["manages"],
  scopes: readonly Scope[],
): readonly ResolvedRlsManages[] | undefined {
  if (manages === undefined) {
    return undefined;
  }
  const entries: ResolvedRlsManages[] = [];
  let rowSpec:
    | { readonly table: string; readonly columns: readonly string[] }
    | undefined;
  for (const [key, entry] of Object.entries(manages)) {
    const name = resolveScope(scopes, key);
    const scope = name === undefined ? undefined : findScope(scopes, name);
    if (scope?.manages === undefined) {
      throw configError(
        `PermDock CLI: rls.manages.${key} must name a scope declared with manages`,
      );
    }
    const table = qualifySqlTable(entry.table);
    quoteTable(table);
    quoteIdent(entry.column);
    const id = entry.id ?? "id";
    quoteIdent(id);
    let columns: readonly string[] | undefined;
    if (entry.columns !== undefined) {
      if (
        !Array.isArray(entry.columns) ||
        entry.columns.length === 0 ||
        entry.columns.length > 50
      ) {
        throw configError(
          `PermDock CLI: rls.manages.${key}.columns must list between 1 and 50 column names`,
        );
      }
      const seen = new Set<string>();
      for (const column of entry.columns) {
        if (typeof column !== "string" || column === "") {
          throw configError(
            `PermDock CLI: rls.manages.${key}.columns must contain non-empty column names`,
          );
        }
        quoteIdent(column);
        if (seen.has(column)) {
          throw configError(
            `PermDock CLI: rls.manages.${key}.columns lists '${column}' more than once`,
          );
        }
        seen.add(column);
      }
      columns = [...entry.columns];
      if (
        rowSpec !== undefined &&
        (rowSpec.table !== table ||
          rowSpec.columns.length !== columns.length ||
          rowSpec.columns.some((col, index) => col !== columns?.[index]))
      ) {
        throw configError(
          `PermDock CLI: rls.manages.${key}.columns must agree with the other managing scopes on table and columns`,
        );
      }
      rowSpec = { table, columns };
    }
    entries.push({
      scope: scope.name,
      manages: scope.manages,
      table,
      column: entry.column,
      id,
      ...(columns === undefined ? {} : { columns }),
    });
  }
  return entries.length === 0 ? undefined : entries;
}

function resolveSupportSessions(
  setting: NonNullable<PermDockConfig["rls"]>["supportSessions"],
): ResolvedSupportSessions | undefined {
  if (setting === undefined) {
    return undefined;
  }
  if (setting === "better-supabase") {
    return { mode: "better-supabase" };
  }
  if (
    typeof setting !== "object" ||
    setting === null ||
    typeof setting.table !== "string" ||
    setting.table === ""
  ) {
    throw configError(
      "PermDock CLI: rls.supportSessions must be 'better-supabase' or { table, id?, endedAt?, expiresAt? }",
    );
  }
  const table = qualifySqlTable(setting.table);
  quoteTable(table);
  const id = setting.id ?? "id";
  const endedAt = setting.endedAt ?? "ended_at";
  const expiresAt = setting.expiresAt ?? "expires_at";
  quoteIdent(id);
  quoteIdent(endedAt);
  quoteIdent(expiresAt);
  return { mode: "table", table, id, endedAt, expiresAt };
}

function supportForbidsOf(
  scopes: readonly Scope[],
): Readonly<Record<string, readonly string[]>> | undefined {
  const out: Record<string, readonly string[]> = {};
  for (const scope of scopes) {
    if (scope.support !== undefined && scope.support.forbid.length > 0) {
      out[scope.support.kind] = scope.support.forbid;
    }
  }
  return Object.keys(out).length === 0 ? undefined : out;
}

/**
 * The SQL context every emitter reads, from the flags, `rls` config and the
 * policy.
 */
export function buildContext(
  input: RlsGenerateInput,
  policy: Policy,
  options: GenerateOptions,
): GenerateContext | Refusal {
  const rls = input.config.rls;
  const memberships: RlsMemberships | undefined =
    parseMembershipsFlag(input.memberships) ?? rls?.memberships;
  if (input.rbac && input.dialect !== "supabase") {
    return {
      refusal: `rls({ rbacScaffold: 'supabase' }) needs rls.dialect supabase (got ${input.dialect})`,
    };
  }
  const schema =
    input.rbacSchema ?? rls?.schema ?? rls?.rbac?.schema ?? PERMDOCK_SCHEMA;
  const authorize = resolveAuthorize(input.config, {
    authorize: input.authorize,
    rbac: input.rbac,
    memberships,
  });
  const writeTable = rls?.customRoleWrites?.roles;
  const guard =
    writeTable?.tenant === undefined
      ? undefined
      : {
          table: writeTable.table,
          tenant: writeTable.tenant,
          skip: writeTable.skip,
          declared: [...roleNames(policy)].toSorted(),
        };
  const memberSources = membershipSourcesOf(input.config).map((source) =>
    guard === undefined ? source : (source.guarded?.(guard) ?? source),
  );
  const sources = authorize === "database" ? memberSources : undefined;
  const scopes = scopeList(policy.scopes);
  const claimsFirst = claimsFirstFor(input, authorize, scopes, memberships);
  const suspension = checkSuspension(rls?.suspension, scopes);
  const hookRoles = input.config.supabase?.hook?.roles;
  const roles = rls?.roles ?? (hookRoles === false ? undefined : hookRoles);
  if (roles !== undefined && input.rbac) {
    return {
      refusal:
        "rls({ rbacScaffold: 'supabase' }) creates its own user_roles (user_id, role app_role); drop rls.roles (or supabase.hook.roles) or rbacScaffold",
    };
  }
  const requires = writeRequirement(policy, rls?.customRoleWrites?.requires);
  if (requires.error !== undefined) {
    return { refusal: requires.error };
  }
  const qualifying =
    input.customRoles === true || customRolesOn(rls)
      ? qualifierPlans(policy, rls, authorize)
      : {};
  if ("error" in qualifying) {
    return { refusal: qualifying.error };
  }
  if (
    rls?.customRoleWrites?.audit !== undefined &&
    rls.customRoleWrites.roles?.primaryKey === undefined
  ) {
    return {
      refusal:
        "rls.customRoleWrites.audit needs rls.customRoleWrites.roles.primaryKey: only the by-id writers call it",
    };
  }
  const readers: unknown = rls?.trustedReaders;
  if (
    readers !== undefined &&
    (!Array.isArray(readers) ||
      !readers.every((name) => typeof name === "string" && name !== ""))
  ) {
    return {
      refusal:
        "rls.trustedReaders must list Postgres role names, such as ['service_role']",
    };
  }
  const contactsSetting: unknown = rls?.contacts;
  if (
    contactsSetting !== undefined &&
    (contactsSetting === null ||
      typeof contactsSetting !== "object" ||
      Array.isArray(contactsSetting) ||
      !Object.entries(contactsSetting).every(
        ([key, value]) =>
          (key === "via" || key === "table" || key === "user") &&
          typeof value === "string" &&
          value !== "",
      ))
  ) {
    return {
      refusal:
        "rls.contacts must be an object like { via: 'contact', table: 'portal_users', user: 'user_id' }",
    };
  }
  const contacts = contactPlan(policy, rls?.contacts);
  const ownership = ownershipRules(policy, scopes);
  const graph = graphPlan(policy);
  let tenantAuthentication: ReturnType<typeof resolveTenantAuthentication>;
  try {
    tenantAuthentication = resolveTenantAuthentication(
      rls?.tenantAuthentication,
      input.dialect,
    );
  } catch (cause) {
    return { refusal: describeError(cause) };
  }
  const approvalExcludes = hasApprovalExcludes(policy)
    ? approvalExcludeSelectors(policy)
    : undefined;
  const apiKeys = apiKeysPlan(
    rls?.apiKeys,
    new Set(roleNames(policy)),
    Object.fromEntries(renamedKeys(policy.vocabulary.permissions)),
  );
  const memoLifetime: unknown = rls?.memoLifetime;
  if (
    memoLifetime !== undefined &&
    memoLifetime !== "statement" &&
    memoLifetime !== "transaction"
  ) {
    return { refusal: "rls.memoLifetime must be 'statement' or 'transaction'" };
  }
  const liveSessions: unknown = rls?.liveSessions;
  if (
    liveSessions !== undefined &&
    liveSessions !== false &&
    liveSessions !== "better-supabase" &&
    liveSessions !== "permdock"
  ) {
    return {
      refusal:
        "rls.liveSessions must be 'better-supabase', 'permdock' or false",
    };
  }
  if (
    (liveSessions === "better-supabase" || liveSessions === "permdock") &&
    input.dialect !== "supabase"
  ) {
    return {
      refusal: `rls.liveSessions reads Supabase Auth sessions, which only the supabase dialect has (got ${input.dialect})`,
    };
  }
  const tokenScopesSetting: unknown = rls?.tokenScopes;
  if (!isTokenScopesSetting(tokenScopesSetting)) {
    return {
      refusal:
        "rls.tokenScopes must be true, false or { delegations?: boolean, clients?: { [clientId]: true | string[] }, clientNames?: { [name]: string | string[] | undefined } }",
    };
  }
  const tokenScopes = tokenScopesPlan(tokenScopesSetting, policy);
  const unknownScope = unknownClientScope(tokenScopesSetting, tokenScopes);
  if (unknownScope !== undefined) {
    return {
      refusal: `rls.tokenScopes.clients['${unknownScope.client}'] lists '${unknownScope.scope}', which is no identity scope and reaches no permission`,
    };
  }
  const interactiveOnly = interactiveOnlyKeys(policy);
  let manages: readonly ResolvedRlsManages[] | undefined;
  let supportSessions: ResolvedSupportSessions | undefined;
  let plans: ResolvedRlsPlans | undefined;
  let vias: ReturnType<typeof resolveVias>;
  try {
    manages = resolveManages(rls?.manages, scopes);
    supportSessions = resolveSupportSessions(rls?.supportSessions);
    plans = resolvePlans(rls?.plans, policy);
    checkSharedTables(rls?.tables);
    vias = resolveVias(rls?.tables, scopes, input.dialect);
  } catch (cause) {
    return { refusal: describeError(cause) };
  }
  const supportForbids = supportForbidsOf(scopes);
  const tableless = tablelessResources(rls?.tables);
  const hook = input.config.supabase?.hook;
  const hookBroadcast =
    input.dialect === "supabase" &&
    hook !== undefined &&
    hook.version !== false &&
    hook.broadcast !== false
      ? (hook.broadcast?.topic ?? AUTHZ_TOPIC)
      : undefined;
  const hookVersionBump =
    input.dialect === "supabase" && hook !== undefined && hook.version !== false
      ? `${quoteIdent(hook.schema ?? schema)}.${quoteIdent(AUTHZ_VERSION_BUMP)}`
      : undefined;
  let ctx: RlsSqlContext = {
    dialect: input.dialect,
    scopes,
    tenantClaim: rls?.tenantClaim ?? supabaseTenantClaim,
    ...roleMemberScopesOf(rls?.migrate),
    ...(rls?.roleValues === undefined ? {} : { roleValues: rls.roleValues }),
    ...(rls?.settings === undefined
      ? {}
      : {
          settings: {
            table: rls.settings.table,
            tenant: rls.settings.tenant ?? "tenant_id",
            key: rls.settings.key ?? "key",
            value: rls.settings.value ?? "value",
          },
        }),
    ...(typeof rls?.approvals === "object" && rls.approvals.grants === true
      ? {
          approvalGrants: {
            table: rls.approvals.table ?? `${schema}.approval_requests`,
          },
        }
      : {}),
    ...(rls?.tenants === "all" ? { tenants: "all" as const } : {}),
    gucPrefix: input.gucPrefix ?? rls?.gucPrefix ?? "app",
    ...(rls?.actions === undefined ? {} : { actions: rls.actions }),
    ...(tableless.size === 0 ? {} : { tableless }),
    inlineFunctions: input.inlineFunctions || rls?.inlineFunctions === true,
    schema,
    authorize,
    ...(claimsFirst === undefined ? {} : { claimsFirst }),
    roleClaim: rls?.roleClaim ?? "user_role",
    tenantType: input.tenantType ?? firstScopeType(rls?.scopeTypes, scopes),
    ...(rls?.scopeTypes === undefined ? {} : { scopeTypes: rls.scopeTypes }),
    ...(rls?.idTypes === undefined ? {} : { idTypes: rls.idTypes }),
    ...(rls?.memo === "better-supabase"
      ? { memo: "better-supabase" as const }
      : {}),
    ...(rls?.memo === undefined || rls.memo === "none"
      ? { noMemo: true as const }
      : {}),
    ...(rls?.memo === undefined ||
    rls.memo === "none" ||
    rls.memoLifetime !== "transaction"
      ? {}
      : {
          memoSpan:
            input.dialect === "supabase" &&
            hook !== undefined &&
            hook.version !== false
              ? {
                  version: `select ${quoteIdent(schema)}.${MEMO_VERSION}()`,
                  versionTable: `${quoteIdent(hook.schema ?? schema)}.${quoteIdent(AUTHZ_VERSION_TABLE)}`,
                }
              : {},
        }),
    ...(memberships === undefined ? {} : { memberships }),
    ...(sources === undefined || sources.length === 0 ? {} : { sources }),
    ...(memberSources === undefined || memberSources.length === 0
      ? {}
      : { memberSources }),
    ...(input.dialect === "supabase" &&
    input.config.supabase?.hook?.teams !== undefined
      ? {
          hookTeams: input.config.supabase.hook.teams,
          hookSecurity: input.config.supabase.hook.security ?? "invoker",
        }
      : {}),
    ...(suspension === undefined ? {} : { suspension }),
    ...(roles === undefined ? {} : { roles }),
    ...(input.customRoles === true || customRolesOn(rls)
      ? {
          customRoles: {
            ...customRoleNames(policy, requires.keys),
            ...(qualifying.plans === undefined
              ? {}
              : { qualifiers: qualifying.plans }),
            ...(rls?.customRoleWrites?.roles === undefined
              ? {}
              : { table: rls.customRoleWrites.roles }),
            ...(rls?.customRoleWrites?.audit === undefined
              ? {}
              : { audit: rls.customRoleWrites.audit }),
            ...(hookBroadcast === undefined
              ? {}
              : { broadcast: { topic: hookBroadcast } }),
            ...(hookVersionBump === undefined
              ? {}
              : { versionBump: hookVersionBump }),
          },
        }
      : {}),
    ...(input.capabilities === true || rls?.capabilities === true
      ? { capabilities: true as const }
      : {}),
    ...(apiKeys === undefined ? {} : { apiKeys }),
    ...(tokenScopes === undefined ? {} : { tokenScopes }),
    ...(liveSessions === "better-supabase" || liveSessions === "permdock"
      ? { liveSessions }
      : {}),
    ...(interactiveOnly === undefined ? {} : { interactiveOnly }),
    ...(manages === undefined ? {} : { manages }),
    ...(supportSessions === undefined ? {} : { supportSessions }),
    ...(plans === undefined ? {} : { plans }),
    ...(supportForbids === undefined ? {} : { supportForbids }),
    ...(rls?.anonymousSignIns === "deny"
      ? { anonymousSignIns: "deny" as const }
      : {}),
    ...(ownership === undefined ? {} : { ownership }),
    ...(contacts === undefined ? {} : { contacts }),
    ...(approvalExcludes === undefined ? {} : { approvalExcludes }),
    ...(tenantAuthentication === undefined ? {} : { tenantAuthentication }),
    ...seedsContext(rls),
    ...(rls?.ownershipTriggers === undefined
      ? {}
      : {
          skipOwnershipTriggers: skippedOwnershipTriggers(
            rls.ownershipTriggers,
            scopes,
          ),
        }),
    ...(rls?.assignments === undefined
      ? {}
      : {
          assignments:
            rls.assignments === true
              ? { tables: [] }
              : {
                  tables: rls.assignments.tables ?? [],
                  ...(rls.assignments.ownRole === undefined
                    ? {}
                    : { ownRole: rls.assignments.ownRole }),
                },
        }),
    ...(options.fieldsMode === undefined ? {} : { fields: options.fieldsMode }),
    ...(options.fieldWrites ? { fieldWrites: true as const } : {}),
    ...(vias === undefined ? {} : { vias }),
    ...(graph.size === 0 && inheritTargets(policy).length === 0
      ? {}
      : {
          graph: {
            closures: closureDepths(graph),
            resources: policy.resources,
            ...(rls?.tables === undefined
              ? {}
              : { tables: tableNames(rls.tables) ?? {} }),
          },
        }),
  };
  if (ctx.customRoles !== undefined) {
    for (const scope of scopes) {
      if (scope.manages === undefined) {
        continue;
      }
      const rootType = scopeTypeOf(ctx, scope.manages);
      const managingType = scopeTypeOf(ctx, scope.name);
      if (rootType !== managingType) {
        return {
          refusal: `custom roles in managing scope '${scope.name}' need the same id type as '${scope.manages}' (got ${managingType} vs ${rootType})`,
        };
      }
    }
  }
  const from =
    typeof rls?.customRoles === "object" ? rls.customRoles.from : undefined;
  if (from?.sync === "trigger" && ctx.customRoles !== undefined) {
    try {
      ctx = {
        ...ctx,
        customRoles: {
          ...ctx.customRoles,
          sync: customRoleSyncSql(ctx, from, rls?.migrate),
        },
      };
    } catch (cause) {
      return { refusal: describeError(cause) };
    }
  }
  const [unsatisfied] = unsatisfiedKinds(ctx, policy);
  if (unsatisfied !== undefined) {
    return {
      refusal: `role ${unsatisfied.role} is for ${unsatisfied.for.join(", ")}, but its membership sources hold ${unsatisfied.sources.join(", ")}: no membership can hold it; set via on a source to one of those kinds`,
    };
  }
  const names = resolveNames(policy, input.config, {
    schema,
    gucPrefix: ctx.gucPrefix,
    tenantClaim: ctx.tenantClaim,
  });
  return { ctx, names, graph, ownership, schema, authorize };
}
