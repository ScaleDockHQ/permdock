import type { CompiledBranch, CompiledPolicy } from "../sql/compile.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { sole } from "../../core/compact.ts";
import { SQL_HELPER_DEFS } from "../../supabase/sql-helpers.ts";
import { configError } from "../core/errors.ts";
import { branchClauses, wrapSql } from "../sql/clauses.ts";
import { qualified } from "../sql/quote.ts";
import { subjectClaimJsonSql } from "../sql/subject.ts";
import { supportLiveExpr } from "./support-tenant.ts";

export type PolicyShape = {
  /**
   * One policy per role and permission (the pre-helper layout) instead of one
   * per table and command.
   */
  readonly perRole: boolean;
  /** Name template: `{table}`, `{op}`, `{role}`, `{permission}`. */
  readonly name?: string;
};

/**
 * Each database role gets its own policy, so no role sees two permissive
 * policies for one command.
 */
const AUDIENCES = ["authenticated", "anon"] as const;

const DEFAULT_POLICY_NAME = "{table}_{op}";
const DEFAULT_PER_ROLE_NAME = "{role}_{permission}";

const PLACEHOLDER = /\{(table|op|role|permission)\}/gu;

function sanitize(name: string): string {
  return name.replaceAll(/[^A-Za-z0-9_]/gu, "_");
}

function render(
  template: string,
  values: Readonly<Record<"table" | "op" | "role" | "permission", string>>,
): string {
  return sanitize(
    template.replaceAll(
      PLACEHOLDER,
      (_match, key: keyof typeof values) => values[key],
    ),
  );
}

/**
 * Rejects a template that cannot name every policy of the chosen shape
 * uniquely.
 */
function assertPolicyName(template: string, perRole: boolean): void {
  if (!perRole && /\{(role|permission)\}/u.test(template)) {
    throw configError(
      "PermDock CLI: --policy-name {role} and {permission} need --policy-per-role; a collapsed policy covers several roles",
    );
  }
  if (
    !perRole &&
    !(template.includes("{table}") && template.includes("{op}"))
  ) {
    throw configError(
      "PermDock CLI: --policy-name needs {table} and {op} so each table and command gets its own policy",
    );
  }
}

export function orSql(parts: readonly string[]): string {
  const distinct = [...new Set(parts)];
  if (distinct.includes("true")) {
    return "true";
  }
  return sole(distinct) ?? distinct.map(wrapSql).join(" or ");
}

function negate(sql: string | undefined): string | undefined {
  return sql === undefined ? undefined : `(${sql}) is not true`;
}

function distinctBranches(parts: readonly string[]): readonly string[] {
  const distinct = [...new Set(parts)];
  return distinct.includes("true") ? ["true"] : distinct;
}

function policyOf(
  name: string,
  branch: CompiledBranch,
  using: string | undefined,
  check: string | undefined,
  keys: readonly (string | undefined)[] = [branch.grantKey],
  branches?: {
    readonly using?: readonly string[];
    readonly check?: readonly string[];
  },
): CompiledPolicy {
  const deny = branch.effect === "deny";
  const policy: {
    -readonly [K in keyof CompiledPolicy]: CompiledPolicy[K];
  } = {
    name,
    table: branch.table,
    command: branch.command,
    effect: branch.effect,
    roles: branch.roles,
  };
  const finalUsing = deny ? negate(using) : using;
  const finalCheck = deny ? negate(check) : check;
  if (finalUsing !== undefined) {
    policy.using = finalUsing;
    if (branches?.using !== undefined && branches.using.length > 0) {
      policy.usingBranches = branches.using;
    }
  }
  if (finalCheck !== undefined) {
    policy.check = finalCheck;
    if (branches?.check !== undefined && branches.check.length > 0) {
      policy.checkBranches = branches.check;
    }
  }
  const named = [
    ...new Set(keys.filter((key): key is string => key !== undefined)),
  ];
  if (named.length > 0) {
    policy.keys = named;
  }
  return policy;
}

function uniqueName(names: Map<string, number>, name: string): string {
  const seen = names.get(name) ?? 0;
  names.set(name, seen + 1);
  return seen === 0 ? name : `${name}_${seen + 1}`;
}

function perRolePolicies(
  branches: readonly CompiledBranch[],
  template: string,
): CompiledPolicy[] {
  const names = new Map<string, number>();
  return branches.map((branch) => {
    const clauses = branchClauses(branch);
    const deny = branch.effect === "deny";
    const base = render(template, {
      table: branch.table,
      op: branch.command,
      role: branch.label,
      permission: branch.permissionKey,
    });
    const name = `${deny ? "deny_" : ""}${base}${branch.coverage === true ? "_select_coverage" : ""}`;
    return policyOf(
      uniqueName(names, name),
      branch,
      clauses.using,
      clauses.check,
      [branch.grantKey],
      {
        ...(clauses.using === undefined ? {} : { using: [clauses.using] }),
        ...(clauses.check === undefined ? {} : { check: [clauses.check] }),
      },
    );
  });
}

/**
 * Branches of one grant-key group share their row condition, so the group
 * becomes one OR branch whose access ORs the helper calls of each scope.
 */
function mergeGroups(branches: readonly CompiledBranch[]): CompiledBranch[] {
  const merged: { branch: CompiledBranch; accesses: string[] }[] = [];
  const byKey = new Map<string, (typeof merged)[number]>();
  for (const branch of branches) {
    const id =
      branch.grantKey === undefined
        ? undefined
        : `${branch.table}\u0000${branch.command}\u0000${branch.grantKey}\u0000${branch.coverage === true}`;
    const entry = id === undefined ? undefined : byKey.get(id);
    if (entry === undefined) {
      const created = {
        branch,
        accesses: branch.access === undefined ? [] : [branch.access],
      };
      if (id !== undefined) {
        byKey.set(id, created);
      }
      merged.push(created);
      continue;
    }
    if (
      branch.access !== undefined &&
      !entry.accesses.includes(branch.access)
    ) {
      entry.accesses.push(branch.access);
    }
  }
  return merged.map(({ branch, accesses }) =>
    accesses.length <= 1 ? branch : withAccess(branch, orSql(accesses)),
  );
}

function withAccess(branch: CompiledBranch, access: string): CompiledBranch {
  return { ...branch, access };
}

function collapsedPolicies(
  branches: readonly CompiledBranch[],
  template: string,
): CompiledPolicy[] {
  const groups = new Map<string, CompiledBranch[]>();
  for (const branch of mergeGroups(branches)) {
    const id = `${branch.table}\u0000${branch.command}\u0000${branch.effect}`;
    groups.set(id, [...(groups.get(id) ?? []), branch]);
  }
  const names = new Map<string, number>();
  return [...groups.values()].flatMap((group) =>
    AUDIENCES.flatMap((audience) => {
      const members = group.filter((branch) => branch.roles.includes(audience));
      const [first] = members;
      if (first === undefined) {
        return [];
      }
      const deny = first.effect === "deny";
      const clauses = members.map(branchClauses);
      const usings = clauses.flatMap((item) =>
        item.using === undefined ? [] : [item.using],
      );
      const checks = clauses.flatMap((item) =>
        item.check === undefined ? [] : [item.check],
      );
      const base = render(template, {
        table: first.table,
        op: first.command,
        role: first.label,
        permission: first.permissionKey,
      });
      return [
        policyOf(
          uniqueName(
            names,
            `${deny ? "deny_" : ""}${base}${audience === "anon" ? "_anon" : ""}`,
          ),
          { ...first, roles: [audience] },
          usings.length === 0 ? undefined : orSql(usings),
          checks.length === 0 ? undefined : orSql(checks),
          members.map((branch) => branch.grantKey),
          {
            ...(usings.length === 0 ? {} : { using: distinctBranches(usings) }),
            ...(checks.length === 0 ? {} : { check: distinctBranches(checks) }),
          },
        ),
      ];
    }),
  );
}

/**
 * Assembles policies. The default is one PERMISSIVE policy per table, command
 * and database role (Splinter `multiple_permissive_policies` stays quiet), with
 * denies in one RESTRICTIVE policy per table, command and role.
 */
export function assemblePolicies(
  branches: readonly CompiledBranch[],
  shape: PolicyShape,
): CompiledPolicy[] {
  const template =
    shape.name ?? (shape.perRole ? DEFAULT_PER_ROLE_NAME : DEFAULT_POLICY_NAME);
  assertPolicyName(template, shape.perRole);
  return withoutUngrantedDenies(
    shape.perRole
      ? perRolePolicies(branches, template)
      : collapsedPolicies(branches, template),
  );
}

/**
 * Drops each role from a deny that no allow on the same table and command
 * names. The table grants follow the allows, so such a role holds no privilege
 * for the command and Postgres refuses it before any policy runs: the
 * restrictive policy would never apply (PD152).
 */
function withoutUngrantedDenies(
  policies: readonly CompiledPolicy[],
): CompiledPolicy[] {
  const granted = new Set(
    policies
      .filter((item) => item.effect === "allow")
      .flatMap((item) =>
        item.roles.map((role) => `${item.table}\0${item.command}\0${role}`),
      ),
  );
  return policies.flatMap((item) => {
    if (item.effect !== "deny") {
      return [item];
    }
    const roles = item.roles.filter((role) =>
      granted.has(`${item.table}\0${item.command}\0${role}`),
    );
    if (roles.length === 0) {
      return [];
    }
    return [roles.length === item.roles.length ? item : { ...item, roles }];
  });
}

const DEFAULT_READ_ONLY_ACTORS = ["support", "impersonation"] as const;

const ACTOR_KIND = /^[a-z][a-z0-9_-]*$/u;

/**
 * The actor kinds `rls.readOnlyActors` names. Unset is `true`, so an agent or a
 * support session is read-only until its token says otherwise; only `false`
 * answers `undefined`.
 */
export function readOnlyActorKinds(
  setting: boolean | readonly string[] | undefined,
): readonly string[] | undefined {
  if (setting === false) {
    return undefined;
  }
  const kinds =
    setting === undefined || setting === true
      ? DEFAULT_READ_ONLY_ACTORS
      : setting;
  if (kinds.length === 0 || kinds.some((kind) => !ACTOR_KIND.test(kind))) {
    throw configError(
      "PermDock CLI: rls.readOnlyActors must be a boolean or a non-empty list of actor kinds such as 'support'",
    );
  }
  return [...new Set(kinds)];
}

/**
 * `permdock_actor_may_write()`, for hand-written write policies. Names are part
 * of the SQL contract.
 */
export const ACTOR_MAY_WRITE: string = SQL_HELPER_DEFS.actorMayWrite.name;

/**
 * Whether the token may write by its `act` claim (`act`, as SQL `jsonb`), as
 * better-supabase's `actor_may_write()` reads it. The user and an OAuth client
 * chain (no `kind`) write. An agent writes only with the JSON `read_only:
 * false`, and so does a listed support session, which also needs its
 * `session_id` and, with `rls.supportSessions`, a live session. A listed
 * impersonation never writes. A kind PermDock does not know is an invalid
 * actor, which never writes either.
 */
function actorMayWriteCase(
  ctx: RlsSqlContext,
  kinds: readonly string[],
): string {
  const act = subjectClaimJsonSql(ctx, "act");
  const writable = `coalesce(${act} -> 'read_only' = 'false'::jsonb, false)`;
  const live = supportLiveExpr(ctx);
  const support = kinds.includes("support")
    ? `coalesce(${act} ->> 'session_id', '') <> '' and ${writable}${live === undefined ? "" : ` and ${live}`}`
    : "true";
  const custom = kinds.filter(
    (kind) => !["agent", "support", "impersonation"].includes(kind),
  );
  return [
    "case",
    `    when ${act} ->> 'kind' is null and not coalesce(${act} ? 'session_id', false) then true`,
    `    when ${act} ->> 'kind' = 'agent' then ${writable}`,
    `    when coalesce(${act} ->> 'kind', 'support') = 'support' then ${support}`,
    `    when ${act} ->> 'kind' = 'impersonation' then ${String(!kinds.includes("impersonation"))}`,
    ...(custom.length === 0
      ? []
      : [
          `    when ${act} ->> 'kind' = any(array[${custom.map((kind) => `'${kind}'`).join(", ")}]::text[]) then ${writable}`,
        ]),
    "    else false",
    "  end",
  ].join("\n");
}

/**
 * `permdock_actor_may_write()`: {@link actorMayWriteCase} as a function, so
 * hand-written write policies apply the same read-only default.
 */
export function actorMayWriteSql(
  ctx: RlsSqlContext,
  kinds: readonly string[],
): string {
  const fn = qualified(ctx, ACTOR_MAY_WRITE);
  return `-- rls.readOnlyActors: false for a token whose act claim is a read-only agent${kinds
    .filter((kind) => kind !== "agent")
    .map((kind) => `, ${kind}`)
    .join("")} or unknown actor; hand-written write policies call it
create or replace function ${fn}()
returns boolean
language sql
stable
set search_path = ''
as $$
  select ${actorMayWriteCase(ctx, kinds)}
$$;
revoke execute on function ${fn}() from public, anon;
grant execute on function ${fn}() to authenticated;
`;
}

/**
 * The call a generated read-only actor policy makes: one `InitPlan` per
 * statement.
 */
export function actorMayWriteCall(ctx: RlsSqlContext): string {
  return `(select ${qualified(ctx, ACTOR_MAY_WRITE)}())`;
}

const READ_ONLY_ACTOR_SUFFIX = "_read_only_actors";

/** Whether {@link readOnlyActorPolicies} wrote the policy. */
export function isReadOnlyActorPolicy(policy: CompiledPolicy): boolean {
  return (
    policy.effect === "deny" && policy.name.endsWith(READ_ONLY_ACTOR_SUFFIX)
  );
}

/**
 * One restrictive policy per table and write command the allow policies grant
 * to `authenticated`. `passes` is the guard expression, in generated SQL
 * {@link actorMayWriteCall}; the function {@link actorMayWriteSql} writes must
 * come before these policies. Reads are never touched.
 */
export function readOnlyActorPolicies(
  policies: readonly CompiledPolicy[],
  passes: string,
): CompiledPolicy[] {
  const seen = new Set<string>();
  const out: CompiledPolicy[] = [];
  for (const policy of policies) {
    const key = `${policy.table}\u0000${policy.command}`;
    if (
      policy.effect !== "allow" ||
      policy.command === "select" ||
      !policy.roles.includes("authenticated") ||
      seen.has(key)
    ) {
      continue;
    }
    seen.add(key);
    out.push({
      name: sanitize(
        `${policy.table}_${policy.command}${READ_ONLY_ACTOR_SUFFIX}`,
      ),
      table: policy.table,
      command: policy.command,
      effect: "deny",
      roles: ["authenticated"],
      ...(policy.command === "insert" ? {} : { using: passes }),
      ...(policy.command === "delete" ? {} : { check: passes }),
    });
  }
  return out;
}
