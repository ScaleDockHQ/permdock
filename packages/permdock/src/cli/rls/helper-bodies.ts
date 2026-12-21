import type { SqlMembershipSource } from "../../supabase/sources.ts";
import type { CheckedPermission, RlsSqlContext } from "../sql/context.ts";
import type { RlsMembershipTable } from "../types.ts";
import type { MemoConfig } from "./memo-sql.ts";

import { scopeColumn } from "../../conditions/compile.ts";
import { findScope } from "../../core/scopes.ts";
import { sqlTextArray } from "../../core/sql.ts";
import {
  activeInstanceChecks,
  activeMembershipSql,
  activeSubjectSql,
  activeUserChecks,
  disabledKeep,
  grantKeySql,
  grantPermissionSql,
  keptRowSql,
} from "../sql/active.ts";
import { tenantTypeOf } from "../sql/columns.ts";
import { memberRoleOf, scopeSources, scopeTable } from "../sql/names.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { CUSTOM_ROLES, HELPERS, rootName, signedIn } from "../sql/shared.ts";
import {
  globalKindFilterSql,
  keyTenantSql,
  advisorClaimExpiryLines,
  advisorExpiryLines,
  assertAdvisorSources,
  contactCustomSql,
  kindFilterSql,
  memberVia,
  subjectClaimJsonSql,
  subjectIdSql,
} from "../sql/subject.ts";
import { customKeysArrayQuery, customKeysQuery } from "./custom-roles.ts";
import {
  activeTenant,
  andLine,
  customKeysJoin,
  globalRoleRows,
  instancesActive,
  keyTenantLine,
  membershipRows,
  narrowsTo,
  roleRows,
  userActive,
} from "./helper-rows.ts";
import {
  memoFunctionBody,
  memoHitList,
  memoizedSetofSql,
  memoWriteSql,
  SETOF_ROWS,
} from "./memo-sql.ts";
import { supportNarrowSql } from "./support-tenant.ts";
import { membershipTenantSql } from "./tenant-authentication.ts";

/** The call that answers the grant keys a declared role holds on a scope. */
function roleKeys(ctx: RlsSqlContext, scope: string, role: string): string {
  return `${qualified(ctx, "permdock_role_keys")}(${quoteLiteral(scope)}, ${role})`;
}

/**
 * How a body reaches the grant keys of a declared role. A body that lists every
 * key (`set`) reads them through a lateral call of
 * `permdock_role_grant_keys(scope, role)`. A body that checks one key probes
 * `role_permissions` by its whole primary key instead: the lateral call read
 * every key of the role for each membership row and filtered afterwards, about
 * 0.05 ms per membership. With `rls.seeds: 'view'` both read the jsonb map
 * `permdock_role_keys(scope, role)`, which a hash lookup answers where the
 * view's `values` list is scanned. When `ctx.grantKeys` names the keys a caller
 * reads, the set form lists only those keys of each role.
 */
function rpJoin(
  ctx: RlsSqlContext,
  scope: string,
  role: string,
  set: boolean,
  indent: string,
): string {
  if (!set) {
    return "";
  }
  const wanted = ctx.grantKeys;
  if (wanted !== undefined) {
    return ctx.seeds === "view"
      ? `${indent}cross join lateral (select rpk.grant_key from pg_catalog.unnest(${wanted}) rpk(grant_key) where jsonb_exists(${roleKeys(ctx, scope, role)}, rpk.grant_key)) rp(grant_key)\n`
      : `${indent}cross join lateral (select rpk.grant_key from ${qualified(ctx, "role_permissions")} rpk where rpk.role = ${role} and rpk.scope = ${quoteLiteral(scope)} and rpk.grant_key = any(${wanted})) rp(grant_key)\n`;
  }
  if (ctx.seeds !== "view") {
    return `${indent}cross join lateral ${qualified(ctx, HELPERS.roleGrantKeys)}(${quoteLiteral(scope)}, ${role}) rp(grant_key)\n`;
  }
  return `${indent}cross join lateral jsonb_array_elements_text(coalesce(${roleKeys(ctx, scope, role)}, '[]'::jsonb)) rp(grant_key)\n`;
}

function rpConds(
  ctx: RlsSqlContext,
  scope: string,
  role: string,
  set: boolean,
): readonly string[] {
  if (set) {
    return [];
  }
  if (ctx.seeds !== "view") {
    return [
      `exists (select 1 from ${qualified(ctx, "role_permissions")} rp where rp.role = ${role} and rp.grant_key = p_grant and rp.scope = ${quoteLiteral(scope)})`,
    ];
  }
  return [`jsonb_exists(${roleKeys(ctx, scope, role)}, p_grant)`];
}

function rpWhere(
  ctx: RlsSqlContext,
  scope: string,
  role: string,
  set: boolean,
  indent: string,
): string {
  return rpConds(ctx, scope, role, set)
    .map((cond) => `\n${indent}and ${cond}`)
    .join("");
}

function hasSetBody(ctx: RlsSqlContext): string {
  const active = userActive(ctx, "    ")
    .map((line) => `\n${line}`)
    .join("");
  const custom = ctx.customRoles;
  if (ctx.authorize === "database") {
    const ur = globalRoleRows(ctx);
    const declared = `  select rp.grant_key
  from ${ur.from}
${rpJoin(ctx, "global", ur.roleSql, true, "  ")}  where ${ur.userSql} = ${subjectIdSql(ctx)}${rpWhere(ctx, "global", ur.roleSql, true, "    ")}${andLine("    ", globalKindFilterSql(ctx, ur.roleSql))}${active}`;
    if (custom === undefined) {
      return declared;
    }
    const keys = customKeysQuery(ctx, {
      scope: "global",
      role: ur.roleSql,
      tenant: undefined,
      instance: undefined,
    });
    return `${declared}
  union
  select ck.grant_key
  from ${ur.from}
  cross join lateral (${keys}) ck(grant_key)
  where ${ur.userSql} = ${subjectIdSql(ctx)}
    and not (${ur.roleSql} = any(${sqlTextArray(custom.declared)}))${active}`;
  }
  const declared = `  select rp.grant_key
  from ${roleRows(ctx)}
${rpJoin(ctx, "global", "r.role", true, "  ")}  where ${signedIn(ctx)}${rpWhere(ctx, "global", "r.role", true, "    ")}${andLine("    ", globalKindFilterSql(ctx, "r.role"))}${active}`;
  if (custom === undefined) {
    return declared;
  }
  const claim = subjectClaimJsonSql(ctx, GLOBAL_GRANTS_CLAIM);
  return `${declared}
  union
  select ck.grant_key
  from ${roleRows(ctx)}
  cross join lateral (select ${claim} -> r.role as g) cg
${customKeysJoin(
  ctx,
  "global",
  claimEntries("left(e, 1) not in ('-', '@')", "e"),
  claimEntries("left(e, 1) = '-'", "substr(e, 2)"),
  claimEntries("left(e, 1) = '@'", "substr(e, 2)"),
)}
  where ${signedIn(ctx)}
    and jsonb_typeof(cg.g) = 'array'
    and not (r.role = any(${sqlTextArray(custom.declared)}))${active}`;
}

export function hasBody(ctx: RlsSqlContext): string {
  if (ctx.grantSet === true) {
    return hasSetBody(ctx);
  }
  const active = userActive(ctx, "      ")
    .map((line) => `\n${line}`)
    .join("");
  const custom = ctx.customRoles;
  if (ctx.authorize === "database") {
    const ur = globalRoleRows(ctx);
    const declared = `  select exists (
    select 1
    from ${ur.from}
${rpJoin(ctx, "global", ur.roleSql, false, "    ")}    where ${ur.userSql} = ${subjectIdSql(ctx)}${rpWhere(ctx, "global", ur.roleSql, false, "      ")}${andLine("      ", globalKindFilterSql(ctx, ur.roleSql))}${active}
  )`;
    if (custom === undefined) {
      return declared;
    }
    // A platform custom role: rows with no tenant at scope global, held through the global roles table.
    const keys = customKeysQuery(ctx, {
      scope: "global",
      role: ur.roleSql,
      tenant: undefined,
      instance: undefined,
    });
    return `${declared}
  or exists (
    select 1
    from ${ur.from}
    where ${ur.userSql} = ${subjectIdSql(ctx)}
      and not (${ur.roleSql} = any(${sqlTextArray(custom.declared)}))${active}
      and p_grant in (${keys})
  )`;
  }
  const declared = `  select ${signedIn(ctx)} and exists (
    select 1
    from ${roleRows(ctx)}
${rpJoin(ctx, "global", "r.role", false, "    ")}    where ${rpConds(ctx, "global", "r.role", false).join("\n      and ")}${andLine("      ", globalKindFilterSql(ctx, "r.role"))}${active}
  )`;
  if (custom === undefined) {
    return declared;
  }
  // A platform custom role's entries ride the top-level role_grants claim, keyed by role name.
  const claim = subjectClaimJsonSql(ctx, GLOBAL_GRANTS_CLAIM);
  return `${declared}
  or (${signedIn(ctx)} and exists (
    select 1
    from ${roleRows(ctx)}
    cross join lateral (select ${claim} -> r.role as g) cg
    where jsonb_typeof(cg.g) = 'array'
      and not (r.role = any(${sqlTextArray(custom.declared)}))${active}
      ${customKeysSql(
        ctx,
        "global",
        claimEntries("left(e, 1) not in ('-', '@')", "e"),
        claimEntries("left(e, 1) = '-'", "substr(e, 2)"),
        claimEntries("left(e, 1) = '@'", "substr(e, 2)"),
      ).trimStart()}
  ))`;
}

/**
 * The claim `jwt` mode reads platform custom roles from:
 * `customRoleClaim(globalRoles)`.
 */
const GLOBAL_GRANTS_CLAIM = "role_grants";

export function memberColumn(name: string): string {
  return `m.${quoteIdent(name)}`;
}

export function disabledColumn(table: {
  readonly disabledAt?: string;
}): string | undefined {
  return table.disabledAt === undefined
    ? undefined
    : memberColumn(table.disabledAt);
}

export function claimKeptLines(
  ctx: RlsSqlContext,
  indent: string,
  permission?: CheckedPermission,
): string[] {
  return disabledKeep(ctx).length === 0
    ? []
    : [`${indent}and ${keptRowSql("m -> 'keep'", permission)}`];
}

/** Entries of a compact custom-role claim (`cg.g`) that match `where`. */
function claimEntries(where: string, value: string): string {
  return `array(select ${value} from jsonb_array_elements_text(cg.g) e where ${where})`;
}

/** `p_grant in (select permdock_custom_keys(allows, denies, includes, scope))`. */
function customKeysSql(
  ctx: RlsSqlContext,
  scope: string,
  allows: string,
  denies: string,
  includes: string,
): string {
  return `    and p_grant in (select ${qualified(ctx, CUSTOM_ROLES.keys)}(
      ${allows},
      ${denies},
      ${includes},
      ${quoteLiteral(scope)}
    ))`;
}

type TableFilters = {
  readonly owner: string;
  readonly joins: readonly string[];
  readonly filters: readonly string[];
};

function tableFilters(
  ctx: RlsSqlContext,
  scope: string,
  table: RlsMembershipTable,
  tenantColumn: string | undefined,
  grant: string,
  column: string,
): TableFilters {
  const filters: string[] = [];
  if (table.expiresAt !== undefined) {
    const expires = memberColumn(table.expiresAt);
    filters.push(`    and (${expires} is null or ${expires} > now())`);
  }
  filters.push(
    ...advisorExpiryLines(ctx, memberVia(table), table.expiresAt, "    "),
  );
  filters.push(
    ...activeMembershipSql(
      ctx,
      disabledColumn(table),
      grantPermissionSql(grant),
    ).map((part) => `    and ${part}`),
  );
  if (tenantColumn !== undefined && ctx.tenants !== "all") {
    filters.push(
      `    and (${activeTenant(ctx)} is null or ${memberColumn(tenantColumn)}::text = ${activeTenant(ctx)})`,
    );
  }
  const keyed = keyTenantSql(
    ctx,
    tenantColumn === undefined ? undefined : memberColumn(tenantColumn),
  );
  if (keyed !== undefined) {
    filters.push(`    and ${keyed}`);
  }
  // The root scope's own id column is its tenant.
  const tenantOfRow = membershipTenantSql(ctx, scope, tenantColumn, column);
  const support = supportNarrowSql(ctx, scope, tenantOfRow);
  if (support !== undefined) {
    filters.push(`    and ${support}`);
  }
  const user = activeUserChecks(
    ctx,
    memberColumn(table.user),
    "act_user",
    "  ",
  );
  const instances = activeInstanceChecks(
    ctx,
    scope,
    (name) => {
      const held = scopeColumn(table, ctx.scopes, name);
      return held === undefined ? undefined : memberColumn(held);
    },
    (name) => `act_${name}`,
    "  ",
    grantPermissionSql(grant),
  );
  filters.push(...instances.filters.map((part) => `    and ${part}`));
  return {
    owner: `  where ${memberColumn(table.user)} = ${subjectIdSql(ctx)}`,
    joins: [...user.joins, ...instances.joins],
    filters,
  };
}

/**
 * Who a body answers for when it lists holders: the user column cast to
 * `userType` instead of the instance, for the members of `instance`.
 */
type Holder = { readonly userType: string; readonly instance: string };

function tableBranch(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
  table: RlsMembershipTable,
  column: string,
  tenantColumn: string | undefined,
  branch: "declared" | "custom",
  set: boolean,
  declared: readonly string[],
  stale?: boolean,
  holder?: Holder,
): string {
  const grant =
    branch === "custom" && set
      ? "ck.grant_key"
      : set
        ? "rp.grant_key"
        : "p_grant";
  const checks = tableFilters(ctx, scope, table, tenantColumn, grant, column);
  const role = memberRoleOf(table, "m", "  ");
  const kind = kindFilterSql(
    ctx,
    role.sql,
    memberVia(table),
    grantKeySql(grant),
  );
  const noContact = contactCustomSql(ctx, memberVia(table));
  const gate =
    stale === true
      ? [`    and not (select ${qualified(ctx, HELPERS.tokenCurrent)}())`]
      : [];
  const custom = ctx.customRoles;
  // A custom role asked by one grant key probes its entries once per membership
  // into `pdk_m`; the keys of each distinct set of entries are read once.
  const shared = branch === "custom" && !set && custom !== undefined;
  const selected =
    holder === undefined
      ? `${memberColumn(column)}::${type}`
      : `${memberColumn(table.user)}::${holder.userType}`;
  const lines = [
    branch === "declared"
      ? `  select${role.lateral ? " distinct" : ""} ${selected}${set ? ", rp.grant_key" : ""}`
      : shared
        ? `  select ${memberColumn(column)}::${type} as id, pdk_e.keys`
        : `  select ${selected}, ck.grant_key`,
    `  from ${quoteQualified(table.table)} m${role.join}`,
    ...checks.joins,
    ...(shared
      ? [
          `  cross join lateral (${customKeysArrayQuery(ctx, probeOf(ctx, scope, column, tenantColumn, role.sql))}) pdk_e`,
        ]
      : []),
    ...(branch === "custom" && set && custom !== undefined
      ? [
          `  cross join lateral (${customKeysQuery(ctx, probeOf(ctx, scope, column, tenantColumn, role.sql))}) ck(grant_key)`,
        ]
      : []),
    ...(branch === "declared"
      ? rpJoin(ctx, scope, role.sql, set, "  ")
          .split("\n")
          .filter((line) => line !== "")
      : []),
    holder === undefined
      ? checks.owner
      : `  where ${memberColumn(column)} = ${holder.instance}`,
    ...gate,
    ...(branch === "declared"
      ? [
          ...rpConds(ctx, scope, role.sql, set).map(
            (cond) => `    and ${cond}`,
          ),
          ...(kind === undefined ? [] : [`    and ${kind}`]),
        ]
      : [
          `    and not (${role.sql} = any(${sqlTextArray(declared)}))`,
          ...(noContact === undefined ? [] : [`    and ${noContact}`]),
        ]),
    ...checks.filters,
  ];
  return lines.join("\n");
}

function probeOf(
  ctx: RlsSqlContext,
  scope: string,
  column: string,
  tenantColumn: string | undefined,
  roleSql: string,
) {
  return {
    scope,
    role: roleSql,
    tenant: `(${memberColumn(tenantColumn ?? column)})::${tenantTypeOf(ctx)}`,
    instance: `${memberColumn(column)}::text`,
  };
}

function tableBody(ctx: RlsSqlContext, scope: string, type: string): string {
  const mapped = scopeTable(ctx, scope);
  if (mapped === undefined) {
    return `  select null::${type}${ctx.grantSet === true ? ", null::text" : ""} where false -- no ${scope} memberships table configured`;
  }
  const { table, column, tenantColumn } = mapped;
  const set = ctx.grantSet === true;
  const custom = ctx.customRoles;
  const branches: string[] = [];
  if (ctx.claimsFirst === true && !set) {
    branches.push(claimDeclaredBody(ctx, scope, type));
    branches.push(
      tableBranch(
        ctx,
        scope,
        type,
        table,
        column,
        tenantColumn,
        "declared",
        set,
        [],
        true,
      ),
    );
  } else {
    branches.push(
      tableBranch(
        ctx,
        scope,
        type,
        table,
        column,
        tenantColumn,
        "declared",
        set,
        [],
      ),
    );
  }
  if (custom === undefined) {
    return branches.join("\n  union\n");
  }
  const held = tableBranch(
    ctx,
    scope,
    type,
    table,
    column,
    tenantColumn,
    "custom",
    set,
    custom.declared,
  );
  if (set) {
    return [...branches, held].join("\n  union\n");
  }
  return withCustomKeys(held, branches, "p_grant");
}

/**
 * `(user_id, grant_key)` for every member of the instance `instance` of `scope`
 * and each grant key their membership holds there, through declared and custom
 * roles, with the same expiry, suspension, disabled and kind filters as
 * `permitted_<scope>_ids_for`. `undefined` unless the scope's memberships are
 * one table, the only form a holder list reads in one query.
 */
export function holderBody(
  ctx: RlsSqlContext,
  scope: string,
  userType: string,
  instance: string,
): string | undefined {
  const mapped = scopeTable(ctx, scope);
  if (mapped === undefined || scopeSources(ctx, scope).length > 0) {
    return undefined;
  }
  const { table, column, tenantColumn } = mapped;
  const holder = { userType, instance };
  const branch = (kind: "declared" | "custom", declared: readonly string[]) =>
    tableBranch(
      ctx,
      scope,
      userType,
      table,
      column,
      tenantColumn,
      kind,
      true,
      declared,
      false,
      holder,
    );
  const custom = ctx.customRoles;
  return custom === undefined
    ? branch("declared", [])
    : [branch("declared", []), branch("custom", custom.declared)].join(
        "\n  union\n",
      );
}

/**
 * The branches of a body asked by one grant key, with the custom roles' branch
 * over `pdk_m`: one row per membership with the compiled keys of its role.
 */
function withCustomKeys(
  members: string,
  declared: readonly string[],
  grant: string,
): string {
  const held = `  select pdk_m.id from pdk_m
  where ${grant} = any(pdk_m.keys)`;
  return `  with pdk_m as (
${members}
  )
${[...declared, held].join("\n  union\n")}`;
}

/** The membership's instance of the first scope, from the canonical claim. */
export function claimTenant(ctx: RlsSqlContext, scope: string): string {
  const root = rootName(ctx);
  return scope === root
    ? `m ->> 'id'`
    : `m -> 'within' ->> ${quoteLiteral(root)}`;
}

function claimDeclaredBody(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
): string {
  const grant = "p_grant";
  const narrow = narrowsTo(ctx, scope)
    ? `\n    and (${activeTenant(ctx)} is null or ${claimTenant(ctx, scope)} = ${activeTenant(ctx)})`
    : "";
  const instances = activeInstanceChecks(
    ctx,
    scope,
    (name) =>
      name === scope ? `m ->> 'id'` : `m -> 'within' ->> ${quoteLiteral(name)}`,
    (name) => `act_${name}`,
    "  ",
    grantPermissionSql(grant),
  );
  const filters = [
    ...activeSubjectSql(ctx).map((part) => `    and ${part}`),
    `    and (select ${qualified(ctx, HELPERS.tokenCurrent)}())`,
    `    and m ->> 'scope' = ${quoteLiteral(scope)}`,
    `    and m ->> 'id' is not null${narrow}${keyTenantLine(ctx, scope, claimTenant(ctx, scope))}`,
    `    and case jsonb_typeof(m -> 'expires_at')
      when 'number' then (m ->> 'expires_at')::numeric > extract(epoch from now())
      else true
    end`,
    ...advisorClaimExpiryLines(ctx, "    "),
    ...claimKeptLines(ctx, "    ", grantPermissionSql(grant)),
    ...instances.filters.map((part) => `    and ${part}`),
  ];
  const kind = kindFilterSql(ctx, "r.role", "m ->> 'via'", grantKeySql(grant));
  return [
    `  select (m ->> 'id')::${type}`,
    `  from ${membershipRows(ctx)}`,
    ...instances.joins,
    ...rpJoin(ctx, scope, "r.role", false, "  ")
      .split("\n")
      .filter((line) => line !== ""),
    `  where ${signedIn(ctx)}`,
    ...rpConds(ctx, scope, "r.role", false).map((cond) => `    and ${cond}`),
    ...(kind === undefined ? [] : [`    and ${kind}`]),
    ...filters,
  ].join("\n");
}

function claimBody(ctx: RlsSqlContext, scope: string, type: string): string {
  const set = ctx.grantSet === true;
  const narrow = narrowsTo(ctx, scope)
    ? `
    and (${activeTenant(ctx)} is null or ${claimTenant(ctx, scope)} = ${activeTenant(ctx)})`
    : "";
  const filtersFor = (
    grant: string,
  ): string => `    and m ->> 'scope' = ${quoteLiteral(scope)}
    and m ->> 'id' is not null${narrow}${keyTenantLine(ctx, scope, claimTenant(ctx, scope))}
    and case jsonb_typeof(m -> 'expires_at')
      when 'number' then (m ->> 'expires_at')::numeric > extract(epoch from now())
      else true
    end${[
      ...advisorClaimExpiryLines(ctx, "    "),
      ...claimKeptLines(ctx, "    ", grantPermissionSql(grant)),
      ...userActive(ctx, "    "),
      ...instancesActive(
        ctx,
        scope,
        (name) =>
          name === scope
            ? `m ->> 'id'`
            : `m -> 'within' ->> ${quoteLiteral(name)}`,
        "    ",
        grantPermissionSql(grant),
      ),
    ]
      .map((line) => `\n${line}`)
      .join("")}`;
  const filters = filtersFor(set ? "rp.grant_key" : "p_grant");
  const noContact = andLine("    ", contactCustomSql(ctx, "m ->> 'via'"));
  const declared = `  select (m ->> 'id')::${type}${set ? ", rp.grant_key" : ""}
  from ${membershipRows(ctx)}
${rpJoin(ctx, scope, "r.role", set, "  ")}  where ${signedIn(ctx)}${rpWhere(ctx, scope, "r.role", set, "    ")}${andLine("    ", kindFilterSql(ctx, "r.role", "m ->> 'via'", grantKeySql(set ? "rp.grant_key" : "p_grant")))}
${filters}`;
  const custom = ctx.customRoles;
  if (custom === undefined) {
    return declared;
  }
  if (set) {
    return `${declared}
  union
  select (m ->> 'id')::${type}, ck.grant_key
  from ${membershipRows(ctx)}
  cross join lateral (select m -> 'grants' -> r.role as g) cg
${customKeysJoin(
  ctx,
  scope,
  claimEntries("left(e, 1) not in ('-', '@')", "e"),
  claimEntries("left(e, 1) = '-'", "substr(e, 2)"),
  claimEntries("left(e, 1) = '@'", "substr(e, 2)"),
)}
  where ${signedIn(ctx)}
    and jsonb_typeof(cg.g) = 'array'
    and not (r.role = any(${sqlTextArray(custom.declared)}))${noContact}
${filtersFor("ck.grant_key")}`;
  }
  // A custom role rides the membership of the scope it is held at.
  return `${declared}
  union
  select (m ->> 'id')::${type}
  from ${membershipRows(ctx)}
  cross join lateral (select m -> 'grants' -> r.role as g) cg
  where ${signedIn(ctx)}
    and jsonb_typeof(cg.g) = 'array'
    and not (r.role = any(${sqlTextArray(custom.declared)}))${noContact}
${filters}
${customKeysSql(
  ctx,
  scope,
  claimEntries("left(e, 1) not in ('-', '@')", "e"),
  claimEntries("left(e, 1) = '-'", "substr(e, 2)"),
  claimEntries("left(e, 1) = '@'", "substr(e, 2)"),
)}`;
}

/**
 * The rows the membership sources select for the subject, one per instance
 * (`scope`, `id`, `within`, `roles`, `via`), with each source's own expiry and
 * suspension filters: the statements the token hook runs.
 */
export function sourcesKeep(sources: readonly SqlMembershipSource[]): boolean {
  return sources.some((source) => source.sql.keeps);
}

export function sourceRows(sources: readonly SqlMembershipSource[]): string {
  const keep = sourcesKeep(sources);
  return sources
    .map((source, index) =>
      source.sql.select(sourceUser(index), keep).replaceAll(/^/gmu, "    "),
    )
    .join("\n    union all\n");
}

function sourceUser(index: number): string {
  return `v_user_${String(index)}`;
}

/**
 * A helper body, and the PL/pgSQL variables it reads: one per membership
 * source, holding `user` as that source's user column type so each `select`
 * compares the column uncast and its index applies.
 */
export type Body = {
  readonly sql: string;
  readonly vars: readonly string[];
  /**
   * Memo configuration; when set, `functionBody` wraps the body in a PL/pgSQL
   * memo.
   */
  readonly memo?: MemoConfig;
};

export function memoizes(ctx: RlsSqlContext): boolean {
  return (
    ctx.noMemo !== true &&
    ctx.authorize === "database" &&
    ctx.dialect === "supabase" &&
    ctx.grantSet !== true &&
    ctx.subjectId === undefined
  );
}

export function sqlBody(sql: string): Body {
  return { sql, vars: [] };
}

export function sourcesBodyOf(
  sql: string,
  sources: readonly SqlMembershipSource[],
  user: string,
): Body {
  return {
    sql,
    vars: sources.map(
      (source, index) =>
        `${sourceUser(index)} ${source.sql.userType} := ${user};`,
    ),
  };
}

export { memoHitList, memoizedSetofSql, memoWriteSql };

/**
 * `language sql`, or `plpgsql` returning the query when the body declares
 * variables.
 */
export function functionBody(
  body: Body,
  parallelSafe = false,
  setof = false,
  returnsSet: boolean = setof,
): string {
  const planner = `cost 1000${setof ? `\nrows ${String(SETOF_ROWS)}` : ""}${parallelSafe ? "\nparallel safe" : ""}`;
  if (body.memo !== undefined) {
    return memoFunctionBody({
      sql: body.sql,
      vars: body.vars,
      memo: body.memo,
    });
  }
  // A placeholder such as `select null::uuid where false` reads no table and no
  // parameter, so it stays SQL: plpgsql_check would flag its unused parameters.
  if (
    body.vars.length === 0 &&
    /^\s*select [^\n]* where false(?: --[^\n]*)?$/u.test(body.sql)
  ) {
    return `language sql
stable
security definer
${planner}
set search_path = ''
as $$
${body.sql}
$$;`;
  }
  // Postgres never inlines a function with a SET clause, so a SQL body would be
  // planned again in every statement that calls it. PL/pgSQL keeps the plan for
  // the session; `use_column` keeps SQL's rule that a column wins over a
  // parameter of the same name.
  const declare =
    body.vars.length === 0
      ? ""
      : `declare
${body.vars.map((line) => `  ${line}`).join("\n")}
`;
  // A body can end in a `--` comment, which would swallow a semicolon on its line.
  const end = body.sql.slice(body.sql.lastIndexOf("\n") + 1).includes("--")
    ? "\n  ;"
    : ";";
  const result = returnsSet
    ? `  return query
${body.sql}${end}`
    : `  return (
${body.sql}
  );`;
  return `language plpgsql
stable
security definer
${planner}
set search_path = ''
as $$
#variable_conflict use_column
${declare}begin
${result}
end;
$$;`;
}

/**
 * `ms.id` for the scope itself and `ms.within ->> name` for an ancestor. The
 * alias is not `s`, which `activeRowSql` binds inside its `exists`.
 */
export function sourceIdOf(scope: string): (name: string) => string {
  return (name) =>
    name === scope ? "ms.id" : `ms.within ->> ${quoteLiteral(name)}`;
}

export function sourceFilters(
  ctx: RlsSqlContext,
  scope: string,
  user: string = subjectIdSql(ctx),
  permission?: CheckedPermission,
  keeps = false,
): string {
  return [
    ...(keeps ? [`    and ${keptRowSql("ms.keep", permission)}`] : []),
    ...userActive(ctx, "    ", user),
    ...instancesActive(ctx, scope, sourceIdOf(scope), "    ", permission),
  ]
    .map((line) => `\n${line}`)
    .join("");
}

function sourcesBody(ctx: RlsSqlContext, scope: string, type: string): Body {
  assertAdvisorSources(ctx);
  const root = rootName(ctx);
  const tenant = sourceIdOf(scope)(root);
  const narrow = narrowsTo(ctx, scope)
    ? `\n    and (${activeTenant(ctx)} is null or ${tenant} = ${activeTenant(ctx)})${keyTenantLine(ctx, scope, tenant)}`
    : keyTenantLine(ctx, scope, tenant);
  const sources = scopeSources(ctx, scope);
  const set = ctx.grantSet === true;
  const rows = `  from (
${sourceRows(sources)}
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)`;
  const declared = `  select (ms.id)::${type}${set ? ", rp.grant_key" : ""}
${rows}
${rpJoin(ctx, scope, "r.role", set, "  ")}  where ${signedIn(ctx)}
    and ms.scope = ${quoteLiteral(scope)}${rpWhere(ctx, scope, "r.role", set, "    ")}${andLine("    ", kindFilterSql(ctx, "r.role", "ms.via", grantKeySql(set ? "rp.grant_key" : "p_grant")))}${narrow}${sourceFilters(ctx, scope, subjectIdSql(ctx), grantPermissionSql(set ? "rp.grant_key" : "p_grant"), sourcesKeep(sources))}`;
  const noContact = andLine("    ", contactCustomSql(ctx, "ms.via"));
  const custom = ctx.customRoles;
  if (custom === undefined) {
    return sourcesBodyOf(declared, sources, subjectIdSql(ctx));
  }
  // A custom role belongs to a tenant (or managing scope instance, or is shared by all), is held at one scope, and may be pinned to one instance of it.
  const ownerExpr =
    findScope(ctx.scopes, scope)?.manages === undefined ? tenant : "(ms.id)";
  const keys = customKeysQuery(ctx, {
    scope,
    role: "r.role",
    tenant: `(${ownerExpr})::${tenantTypeOf(ctx)}`,
    instance: "(ms.id)::text",
  });
  if (set) {
    return sourcesBodyOf(
      `${declared}
  union
  select (ms.id)::${type}, ck.grant_key
${rows}
  cross join lateral (${keys}) ck(grant_key)
  where ${signedIn(ctx)}
    and ms.scope = ${quoteLiteral(scope)}
    and not (r.role = any(${sqlTextArray(custom.declared)}))${noContact}${narrow}${sourceFilters(ctx, scope, subjectIdSql(ctx), grantPermissionSql("ck.grant_key"), sourcesKeep(sources))}`,
      sources,
      subjectIdSql(ctx),
    );
  }
  const arrays = customKeysArrayQuery(ctx, {
    scope,
    role: "r.role",
    tenant: `(${ownerExpr})::${tenantTypeOf(ctx)}`,
    instance: "(ms.id)::text",
  });
  return sourcesBodyOf(
    withCustomKeys(
      `  select (ms.id)::${type} as id, pdk_e.keys
${rows}
  cross join lateral (${arrays}) pdk_e
  where ${signedIn(ctx)}
    and ms.scope = ${quoteLiteral(scope)}
    and not (r.role = any(${sqlTextArray(custom.declared)}))${noContact}${narrow}${sourceFilters(ctx, scope, subjectIdSql(ctx), grantPermissionSql("p_grant"), sourcesKeep(sources))}`,
      [declared],
      "p_grant",
    ),
    sources,
    subjectIdSql(ctx),
  );
}

export function scopedBody(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
): Body {
  if (ctx.authorize !== "database") {
    return sqlBody(claimBody(ctx, scope, type));
  }
  return scopeSources(ctx, scope).length > 0
    ? sourcesBody(ctx, scope, type)
    : sqlBody(tableBody(ctx, scope, type));
}
