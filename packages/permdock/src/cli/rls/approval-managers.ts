import type { RlsSqlContext } from "../sql/context.ts";
import type {
  RlsApprovalManagerChain,
  RlsApprovalManagerChained,
  RlsApprovalManagerEdgeRows,
  RlsApprovalManagerRows,
  RlsApprovalManagers,
} from "../types.ts";

import { MAX_MANAGER_LEVELS } from "../../core/approvers.ts";
import { SQL_HELPER_DEFS } from "../../supabase/sql-helpers.ts";
import { configError } from "../core/errors.ts";
import { tenantTypeOf, userTypeOf } from "../sql/columns.ts";
import {
  qualified,
  quoteIdent,
  quoteQualified,
  quoteLiteral,
} from "../sql/quote.ts";
import { subjectIdSql } from "../sql/subject.ts";

/** Whether the signed-in user manages a requester; better-supabase reads it. */
export const MANAGES: string = SQL_HELPER_DEFS.manages.name;

/**
 * The approver check with `manager` leaves; only `permdock_is_approver` calls
 * it.
 */
export const APPROVES = "permdock_approves";

export const MANAGES_FOR = "permdock_manages_for";

/** The managers' users up a chain of rows, with the step each is at. */
export const CHAIN_MANAGERS = "permdock_chain_managers";

/**
 * How many steps up a walk goes when nothing sets it: the user-edge walks, the
 * row helpers and the deciders. `MAX_MANAGER_LEVELS` is the most any setting
 * may ask for; keeping the default at 8 leaves a walk that never set a depth
 * reaching the managers it always reached.
 */
export const DEFAULT_WALK_DEPTH = 8;

function named(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function names(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every((item) => typeof item === "string")
  );
}

/**
 * The manager relation the walks read, as one edge per user and manager: an
 * edge table as written, or a self-referencing row table joined to itself.
 */
export type ManagerEdges = {
  /** A relation for `from`: a quoted table or a parenthesised select. */
  readonly from: string;
  readonly user: string;
  readonly manager: string;
  readonly tenant?: string;
};

/** Whether Postgres and the runtime know `zone` as an IANA time zone. */
function timeZoneName(zone: unknown): zone is string {
  if (!named(zone)) {
    return false;
  }
  try {
    return (
      new Intl.DateTimeFormat("en", { timeZone: zone }).resolvedOptions()
        .timeZone !== ""
    );
  } catch {
    return false;
  }
}

/** Validates an `active` filter; `at` names it in the error. */
export function activeRows(
  active: unknown,
  at = "rls.approvals.managers.active",
): RlsApprovalManagerRows["active"] | undefined {
  if (active === undefined) {
    return undefined;
  }
  const fields: ReadonlyMap<string, unknown> =
    typeof active === "object" && active !== null && !Array.isArray(active)
      ? new Map(
          Object.entries(active).filter(([, field]) => field !== undefined),
        )
      : new Map();
  const value = (key: string): unknown => fields.get(key);
  const lists = fields.has("active") || fields.has("inactive");
  if (
    (fields.has("status") && !named(value("status"))) ||
    (fields.has("active") && !names(value("active"))) ||
    (fields.has("inactive") && !names(value("inactive"))) ||
    fields.has("status") !== lists ||
    (fields.has("endsOn") && !named(value("endsOn"))) ||
    !(fields.has("status") || fields.has("endsOn"))
  ) {
    throw configError(
      `PermDock CLI: ${at} needs { status } with a non-empty \`active\` or \`inactive\` list of status values, { endsOn } naming a date column, or both`,
    );
  }
  if (
    fields.has("timeZone") &&
    (!fields.has("endsOn") || !timeZoneName(value("timeZone")))
  ) {
    throw configError(
      `PermDock CLI: ${at}.timeZone must be an IANA time zone such as 'Europe/Amsterdam', and needs \`endsOn\``,
    );
  }
  const status = value("status");
  const listed = value("active");
  const unlisted = value("inactive");
  const endsOn = value("endsOn");
  const timeZone = value("timeZone");
  return {
    ...(named(status) ? { status } : {}),
    ...(names(listed) ? { active: listed } : {}),
    ...(names(unlisted) ? { inactive: unlisted } : {}),
    ...(named(endsOn) ? { endsOn } : {}),
    ...(named(timeZone) ? { timeZone } : {}),
  };
}

/** Validates `rls.approvals.managers.chain` and fills its `id` default. */
function checkedChain(
  chain: unknown,
  tenant: unknown,
  ctx: Pick<RlsSqlContext, "scopes">,
): RlsApprovalManagerChain {
  const at = "rls.approvals.managers.chain";
  if (
    typeof chain !== "object" ||
    chain === null ||
    !("table" in chain && named(chain.table)) ||
    !("reportsTo" in chain && named(chain.reportsTo)) ||
    !("user" in chain && named(chain.user)) ||
    ("id" in chain && chain.id !== undefined && !named(chain.id)) ||
    ("tenant" in chain && chain.tenant !== undefined && !named(chain.tenant))
  ) {
    throw configError(
      `PermDock CLI: ${at} needs { table, reportsTo, user }, with optional \`id\`, \`tenant\`, \`active\` and \`depth\`: the self-referencing table, the column naming the manager's row and the user column`,
    );
  }
  const rowTenant =
    "tenant" in chain && named(chain.tenant) ? chain.tenant : tenant;
  if (rowTenant === undefined && ctx.scopes.length > 0) {
    throw configError(
      `PermDock CLI: ${at} needs \`tenant\`, the column that holds each row's tenant; without it a row in one tenant would count in every tenant`,
    );
  }
  const depth = "depth" in chain ? chain.depth : undefined;
  if (
    depth !== undefined &&
    (typeof depth !== "number" ||
      !Number.isInteger(depth) ||
      depth < 1 ||
      depth > MAX_MANAGER_LEVELS)
  ) {
    throw configError(
      `PermDock CLI: ${at}.depth must be a whole number from 1 to ${String(MAX_MANAGER_LEVELS)}`,
    );
  }
  const active = activeRows(
    "active" in chain ? chain.active : undefined,
    `${at}.active`,
  );
  return {
    table: chain.table,
    id: "id" in chain && named(chain.id) ? chain.id : "id",
    reportsTo: chain.reportsTo,
    user: chain.user,
    ...(named(rowTenant) ? { tenant: rowTenant } : {}),
    ...(active === undefined ? {} : { active }),
    ...(depth === undefined ? {} : { depth }),
  };
}

/** Validates `rls.approvals.managers` in any of its forms. */
export function checkedManagers(
  managers: unknown,
  ctx: Pick<RlsSqlContext, "scopes">,
): RlsApprovalManagers {
  if (
    typeof managers === "object" &&
    managers !== null &&
    "chain" in managers
  ) {
    const extra = Object.keys(managers).filter((key) => key !== "chain");
    if (extra.length > 0) {
      throw configError(
        `PermDock CLI: rls.approvals.managers.chain is the whole manager table: it takes { table, id, reportsTo, user, tenant, active } inside \`chain\`, not ${extra.join(", ")} beside it`,
      );
    }
    return { chain: checkedChain(managers.chain, undefined, ctx) };
  }
  const rows =
    typeof managers === "object" &&
    managers !== null &&
    ("reportsTo" in managers || "id" in managers);
  if (
    typeof managers !== "object" ||
    managers === null ||
    !("table" in managers && named(managers.table)) ||
    !("user" in managers && named(managers.user)) ||
    (rows
      ? !("id" in managers && named(managers.id)) ||
        !("reportsTo" in managers && named(managers.reportsTo))
      : !("manager" in managers && named(managers.manager)))
  ) {
    throw configError(
      rows
        ? "PermDock CLI: rls.approvals.managers needs { table, id, reportsTo, user } for a self-referencing table: its id column, the column naming the manager's row and the user column"
        : "PermDock CLI: rls.approvals.managers needs { table, user, manager }: the table that names each user's manager, its user column and its manager column",
    );
  }
  const tenant = "tenant" in managers ? managers.tenant : undefined;
  if (tenant !== undefined && !named(tenant)) {
    throw configError(
      "PermDock CLI: rls.approvals.managers.tenant must be a column name",
    );
  }
  if (tenant === undefined && ctx.scopes.length > 0) {
    throw configError(
      "PermDock CLI: rls.approvals.managers needs `tenant`, the column of the manager table or view that holds each edge's tenant; without it an edge in one tenant would count in every tenant",
    );
  }
  const withTenant = tenant === undefined ? {} : { tenant };
  if (
    rows &&
    "id" in managers &&
    named(managers.id) &&
    "reportsTo" in managers &&
    named(managers.reportsTo)
  ) {
    const active = activeRows(
      "active" in managers ? managers.active : undefined,
    );
    return {
      table: managers.table,
      id: managers.id,
      reportsTo: managers.reportsTo,
      user: managers.user,
      ...withTenant,
      ...(active === undefined ? {} : { active }),
    };
  }
  if (!("manager" in managers && named(managers.manager))) {
    throw configError(
      "PermDock CLI: rls.approvals.managers needs { table, user, manager }",
    );
  }
  const rowTable = edgeRows(
    "rows" in managers ? managers.rows : undefined,
    tenant,
  );
  return {
    table: managers.table,
    user: managers.user,
    manager: managers.manager,
    ...withTenant,
    ...(rowTable === undefined ? {} : { rows: rowTable }),
  };
}

/** Validates `rls.approvals.managers.rows` of the edge form. */
function edgeRows(
  rows: unknown,
  tenant: unknown,
): RlsApprovalManagerEdgeRows | undefined {
  if (rows === undefined) {
    return undefined;
  }
  if (
    typeof rows !== "object" ||
    rows === null ||
    !("table" in rows && named(rows.table)) ||
    !("user" in rows && named(rows.user)) ||
    ("id" in rows && rows.id !== undefined && !named(rows.id)) ||
    ("tenant" in rows && rows.tenant !== undefined && !named(rows.tenant))
  ) {
    throw configError(
      "PermDock CLI: rls.approvals.managers.rows needs { table, user }, with optional `id` and `tenant` column names",
    );
  }
  const rowTenant = "tenant" in rows && named(rows.tenant) ? rows.tenant : "";
  if (tenant !== undefined && rowTenant === "") {
    throw configError(
      "PermDock CLI: rls.approvals.managers.rows needs `tenant` when the edges have one, so a row is managed only through the edges of its own tenant",
    );
  }
  return {
    table: rows.table,
    user: rows.user,
    ...("id" in rows && named(rows.id) ? { id: rows.id } : {}),
    ...(rowTenant === "" ? {} : { tenant: rowTenant }),
  };
}

export function isManagerRows(
  managers: RlsApprovalManagers,
): managers is RlsApprovalManagerRows {
  return "reportsTo" in managers;
}

/** The table `rls.approvals.managers` reads, in any form. */
function tableName(managers: RlsApprovalManagers): string {
  return isManagerChained(managers) ? managers.chain.table : managers.table;
}

/** The quoted names of a chain's table and columns. */
export function quoteChain(chain: RlsApprovalManagerChain): {
  readonly table: string;
  readonly id: string;
  readonly boss: string;
  readonly user: string;
  readonly tenant?: string;
} {
  return {
    table: quoteQualified(chain.table),
    id: quoteIdent(chain.id ?? "id"),
    boss: quoteIdent(chain.reportsTo),
    user: quoteIdent(chain.user),
    ...(chain.tenant === undefined ? {} : { tenant: quoteIdent(chain.tenant) }),
  };
}

/** The tenant column `rls.approvals.managers` walks by, in any form. */
export function managersTenant(
  managers: RlsApprovalManagers,
): string | undefined {
  return isManagerChained(managers) ? managers.chain.tenant : managers.tenant;
}

/** Whether `rls.approvals.managers` is the chain form. */
export function isManagerChained(
  managers: RlsApprovalManagers,
): managers is RlsApprovalManagerChained {
  return "chain" in managers;
}

/** The chain of the chain form as the rows form that `activeRowSql` reads. */
export function chainRows(
  chain: RlsApprovalManagerChain,
): RlsApprovalManagerRows {
  return {
    table: chain.table,
    id: chain.id ?? "id",
    reportsTo: chain.reportsTo,
    user: chain.user,
    ...(chain.tenant === undefined ? {} : { tenant: chain.tenant }),
    ...(chain.active === undefined ? {} : { active: chain.active }),
  };
}

/**
 * The cover condition over `alias`: a cover without `permissions` always
 * counts, and one with them counts when they list `key`, an SQL expression for
 * the permission key the caller decides. Without a key only a cover for every
 * permission counts, the fail-closed side.
 */
export function coverPermissionSql(
  alias: string,
  key: string | undefined,
): string {
  return key === undefined
    ? `${alias}.permissions is null`
    : `(${alias}.permissions is null or ${key} = any (${alias}.permissions))`;
}

function literalList(values: readonly string[]): string {
  return values.map((value) => quoteLiteral(value)).join(", ");
}

/** The row filter of `active`, over `alias`; empty when every row counts. */
export function activeRowSql(
  managers: RlsApprovalManagerRows,
  alias: string,
): string {
  const active = managers.active;
  if (active === undefined) {
    return "";
  }
  const status =
    active.status === undefined
      ? undefined
      : `${alias}.${quoteIdent(active.status)}`;
  const endsOn =
    active.endsOn === undefined
      ? undefined
      : `${alias}.${quoteIdent(active.endsOn)}`;
  return [
    ...(status === undefined || active.active === undefined
      ? []
      : [`${status} in (${literalList(active.active)})`]),
    ...(status === undefined || active.inactive === undefined
      ? []
      : [
          `(${status} is null or ${status} not in (${literalList(active.inactive)}))`,
        ]),
    // The row counts through its last day, in the stated time zone, not the
    // session's.
    ...(endsOn === undefined
      ? []
      : [
          `(${endsOn} is null or ${endsOn} >= (now() at time zone ${quoteLiteral(active.timeZone ?? "UTC")})::date)`,
        ]),
  ]
    .map((clause) => ` and ${clause}`)
    .join("");
}

/** `rls.approvals.managers` as one edge per user and manager. */
export function managerEdges(managers: RlsApprovalManagers): ManagerEdges {
  if (isManagerChained(managers)) {
    return managerEdges(chainRows(managers.chain));
  }
  if (!isManagerRows(managers)) {
    return {
      from: quoteQualified(managers.table),
      user: quoteIdent(managers.user),
      manager: quoteIdent(managers.manager),
      ...(managers.tenant === undefined
        ? {}
        : { tenant: quoteIdent(managers.tenant) }),
    };
  }
  const table = quoteQualified(managers.table);
  const user = quoteIdent(managers.user);
  const tenant =
    managers.tenant === undefined ? undefined : quoteIdent(managers.tenant);
  const tenantColumn =
    tenant === undefined ? "" : `, e.${tenant} as "tenant_id"`;
  const sameTenant =
    tenant === undefined ? "" : ` and b.${tenant} = e.${tenant}`;
  return {
    from: `(select e.${user} as "user_id", b.${user} as "manager_id"${tenantColumn} from ${table} e join ${table} b on b.${quoteIdent(managers.id)} = e.${quoteIdent(managers.reportsTo)}${sameTenant} where e.${user} is not null${activeRowSql(managers, "e")}${activeRowSql(managers, "b")})`,
    user: '"user_id"',
    manager: '"manager_id"',
    ...(tenant === undefined ? {} : { tenant: '"tenant_id"' }),
  };
}

/**
 * `permdock_chain_managers(p_requester, [p_tenant,] p_depth)`: the users above
 * `p_requester`'s rows in a chain of rows, one row per user with the nearest
 * step they are at, at most `p_depth` steps (and `MAX_MANAGER_LEVELS`) up with
 * a cycle guard. The walk goes row to row, so a row without a user account, and
 * a row that is not `active`, pass it on and are not in the result: the rows
 * above them still are. The requester is never in the result. Only the chain
 * form's other functions call it.
 */
function chainManagersSql(
  ctx: RlsSqlContext,
  chain: RlsApprovalManagerChain,
): string {
  const fn = qualified(ctx, CHAIN_MANAGERS);
  const user = userTypeOf(ctx);
  const tenantType = tenantTypeOf(ctx);
  const table = quoteQualified(chain.table);
  const id = quoteIdent(chain.id ?? "id");
  const boss = quoteIdent(chain.reportsTo);
  const column = quoteIdent(chain.user);
  const tenant =
    chain.tenant === undefined ? undefined : quoteIdent(chain.tenant);
  const same = (alias: string, other: string): string =>
    tenant === undefined ? "" : ` and ${alias}.${tenant} = ${other}.${tenant}`;
  const args =
    tenant === undefined
      ? `p_requester ${user}, p_depth integer`
      : `p_requester ${user}, p_tenant ${tenantType}, p_depth integer`;
  const types =
    tenant === undefined
      ? `${user}, integer`
      : `${user}, ${tenantType}, integer`;
  return `
-- approval managers: the users above p_requester's rows in ${chain.table}, passing rows without an account on
create or replace function ${fn}(${args})
returns table (manager_id ${user}, steps integer)
language sql
stable
security definer
cost 1000
rows 10
parallel safe
set search_path = ''
as $$
  with recursive up (id, depth, path) as (
    select b.${id}, 1, array[s.${id}, b.${id}]
    from ${table} s
    join ${table} b on b.${id} = s.${boss}${same("b", "s")}
    where s.${column} = p_requester${tenant === undefined ? "" : ` and s.${tenant} = p_tenant`}
      and b.${id} <> s.${id}
    union all
    select b.${id}, u.depth + 1, u.path || b.${id}
    from up u
    join ${table} m on m.${id} = u.id
    join ${table} b on b.${id} = m.${boss}${same("b", "m")}
    where u.depth < least(p_depth, ${String(MAX_MANAGER_LEVELS)})
      and not (b.${id} = any (u.path))
  )
  select b.${column}, min(u.depth)::integer
  from up u
  join ${table} b on b.${id} = u.id
  where b.${column} is not null
    and b.${column} <> p_requester${activeRowSql(chainRows(chain), "b")}
  group by b.${column}
$$;
revoke execute on function ${fn}(${types}) from public, anon, authenticated;
`;
}

/**
 * `rls.approvals.managers`: `permdock_manages(p_requester, p_levels)` walks the
 * app's manager table, keeping the edges of `p_tenant`, up to `levels` steps
 * (at most `MAX_MANAGER_LEVELS`) with a cycle guard, and `permdock_approves`
 * decides `manager` leaves with it and every other leaf through `base`, the
 * two-argument check. The requester never manages themselves into an approval.
 * `permdock_is_approver(p_approvers, p_tenant, p_requester)` routes through
 * `permdock_approves`, so the call with a requester decides `manager` leaves;
 * without one they match nobody. Without `delegations`, the four-argument
 * `permdock_is_approver` is written here; with them, `approvalDelegationsSql`
 * writes it and calls `permdock_approves` first.
 */
export function approvalManagersSql(
  ctx: RlsSqlContext,
  given: unknown,
  isApprover: string,
  base: string,
  delegations: boolean,
): string {
  const managers = checkedManagers(given, ctx);
  const chained = isManagerChained(managers) ? managers.chain : undefined;
  const edges = managerEdges(managers);
  const table = edges.from;
  const user = edges.user;
  const boss = edges.manager;
  const manages = qualified(ctx, MANAGES);
  const managesFor = qualified(ctx, MANAGES_FOR);
  const approves = qualified(ctx, APPROVES);
  const me = `${subjectIdSql(ctx)}::text`;
  const tenant = edges.tenant;
  const edgeTenant = (alias: string): string =>
    tenant === undefined
      ? ""
      : `\n      and ${alias}.${tenant} = p_tenant::${tenantTypeOf(ctx)}`;
  // The parameter is cast to the column's type, never the column, so an index on the edge table applies.
  const userType = ctx.dialect === "supabase" ? "uuid" : "text";
  const entry = delegations
    ? ""
    : `
-- approvers with managers: permdock_approves for the signed-in user
create or replace function ${isApprover}(p_approvers jsonb, p_tenant text, p_requester text, p_resource text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select ${approves}(p_approvers, p_tenant, p_requester)
$$;
revoke execute on function ${isApprover}(jsonb, text, text, text) from public, anon;
grant execute on function ${isApprover}(jsonb, text, text, text) to authenticated;
`;
  const twoArguments = `
-- approvers with managers: the two-argument call decides manager leaves when it passes the requester
create or replace function ${isApprover}(p_approvers jsonb, p_tenant text default null, p_requester text default null)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(${approves}(p_approvers, p_tenant, p_requester), false)
$$;
revoke execute on function ${isApprover}(jsonb, text, text) from public, anon;
grant execute on function ${isApprover}(jsonb, text, text) to authenticated;
`;
  const managesForSql =
    chained === undefined
      ? `
-- approval managers: whether p_user manages p_requester within p_levels steps of ${tableName(managers)}
create or replace function ${managesFor}(p_user text, p_requester text, p_levels integer, p_tenant text default null)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  with recursive chain (id, depth, path) as (
    select m.${boss}::text, 1, array[p_requester, m.${boss}::text]
    from ${table} m
    where m.${user} = p_requester::${userType}
      and m.${boss} is not null${edgeTenant("m")}
    union all
    select m.${boss}::text, c.depth + 1, c.path || m.${boss}::text
    from chain c
    join ${table} m on m.${user} = c.id::${userType}
    where c.depth < least(p_levels, ${String(MAX_MANAGER_LEVELS)})
      and m.${boss} is not null
      and not (m.${boss}::text = any (c.path))${edgeTenant("m")}
  )
  select coalesce(
    p_requester <> ''
      and p_user <> ''
      and p_levels between 1 and ${String(MAX_MANAGER_LEVELS)}
      and p_user <> p_requester
      and exists (select 1 from chain c where c.id = p_user),
    false
  )
$$;
`
      : `${chainManagersSql(ctx, chained)}
-- approval managers: whether p_user manages p_requester within p_levels steps of ${chained.table}, passing rows without an account on
create or replace function ${managesFor}(p_user text, p_requester text, p_levels integer, p_tenant text default null)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case
    when coalesce(p_requester, '') = ''
      or coalesce(p_user, '') = ''
      or p_user = p_requester
      or p_levels is null
      or p_levels not between 1 and ${String(MAX_MANAGER_LEVELS)} then false
    else coalesce((
      select true
      from ${qualified(ctx, CHAIN_MANAGERS)}(p_requester::${userType}${chained.tenant === undefined ? "" : `, p_tenant::${tenantTypeOf(ctx)}`}, p_levels) c
      where c.manager_id::text = p_user
      limit 1
    ), false)
  end
$$;
`;
  return `${managesForSql}revoke execute on function ${managesFor}(text, text, integer, text) from public, anon, authenticated;

-- approval managers: whether the signed-in user manages p_requester within p_levels steps of ${tableName(managers)}
create or replace function ${manages}(p_requester text, p_levels integer, p_tenant text default null)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select ${managesFor}(${me}, p_requester, p_levels, p_tenant)
$$;
revoke execute on function ${manages}(text, integer, text) from public, anon, authenticated;

-- approval managers: approvers.by with manager leaves; only permdock_is_approver calls it
create or replace function ${approves}(p_approvers jsonb, p_tenant text, p_requester text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_item jsonb;
  v_levels jsonb;
begin
  if p_approvers is null then
    return false;
  end if;
  if jsonb_typeof(p_approvers) = 'array' then
    if jsonb_array_length(p_approvers) = 0 then
      return false;
    end if;
    for v_item in select value from jsonb_array_elements(p_approvers) loop
      if not ${approves}(v_item, p_tenant, p_requester) then
        return false;
      end if;
    end loop;
    return true;
  end if;
  if jsonb_typeof(p_approvers) <> 'object' then
    return false;
  end if;
  case p_approvers ->> 'kind'
    when 'manager' then
      v_levels := coalesce(p_approvers -> 'levels', '1'::jsonb);
      if jsonb_typeof(v_levels) <> 'number' or v_levels::text !~ '^[0-9]{1,2}$' then
        return false;
      end if;
      return coalesce(${manages}(p_requester, v_levels::text::integer, p_tenant), false);
    when 'any-of' then
      if jsonb_typeof(p_approvers -> 'of') <> 'array' then
        return false;
      end if;
      for v_item in select value from jsonb_array_elements(p_approvers -> 'of') loop
        if ${approves}(v_item, p_tenant, p_requester) then
          return true;
        end if;
      end loop;
      return false;
    else
      return ${base}(p_approvers, p_tenant);
  end case;
end;
$$;
revoke execute on function ${approves}(jsonb, text, text) from public, anon, authenticated;
${twoArguments}${entry}`;
}
