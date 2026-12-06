import type { RlsSqlContext } from "../sql/context.ts";
import type {
  RlsApprovalDecider,
  RlsApprovalDeciderRequester,
  RlsApprovalManagers,
} from "../types.ts";

import { MAX_MANAGER_LEVELS } from "../../core/approvers.ts";
import { rootScope } from "../../core/scopes.ts";
import { configError } from "../core/errors.ts";
import { tenantTypeOf } from "../sql/columns.ts";
import { memberIdsHelper } from "../sql/names.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { subjectIdSql } from "../sql/subject.ts";
import { REQUEST_APPROVER_IDS } from "./approval-chain.ts";
import { managerEdges } from "./approval-managers.ts";

/** `permdock_<name>_decides`: whether the caller decides request `p_id`. */
function deciderName(name: string): string {
  return `permdock_${name}_decides`;
}

/** `permdock_<name>_decides_many`: the ids of `p_ids` the caller decides. */
function deciderManyName(name: string): string {
  return `permdock_${name}_decides_many`;
}

const NAME = /^[a-z][a-z0-9_]*$/u;
const TYPE = /^[a-z_][a-z0-9_]*(?: [a-z_][a-z0-9_]*)*$/u;
/** 63 bytes, the identifier limit, minus `permdock__decides_many`. */
const MAX_NAME = 41;

function named(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function fail(name: string, message: string): never {
  throw configError(`PermDock CLI: rls.approvals.deciders.${name} ${message}`);
}

function checkedRequester(
  name: string,
  value: unknown,
): RlsApprovalDeciderRequester {
  if (named(value)) {
    return value;
  }
  if (
    typeof value === "object" &&
    value !== null &&
    "column" in value &&
    named(value.column) &&
    "table" in value &&
    named(value.table) &&
    "user" in value &&
    named(value.user) &&
    (!("id" in value) || value.id === undefined || named(value.id))
  ) {
    return {
      column: value.column,
      table: value.table,
      user: value.user,
      ...("id" in value && named(value.id) ? { id: value.id } : {}),
    };
  }
  return fail(
    name,
    "needs `requester`: the column holding the requester's user id, or { column, table, user } for a column pointing at a row that holds it",
  );
}

function checkedMatch(
  name: string,
  value: unknown,
): RlsApprovalDecider["match"] {
  if (value === undefined) {
    return undefined;
  }
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value).length === 0 ||
    !Object.values(value).every(
      (item: unknown) =>
        named(item) ||
        (Array.isArray(item) &&
          item.length > 0 &&
          item.every((one: unknown) => typeof one === "string")),
    )
  ) {
    return fail(
      name,
      "has a `match` that is not a map of column to a value or a non-empty list of values",
    );
  }
  // SAFETY: every value was checked above to be a string or a string list.
  return value as Readonly<Record<string, string | readonly string[]>>;
}

/** Validates one `rls.approvals.deciders` entry. */
function checkedDecider(
  name: string,
  value: unknown,
  edgeTenant: boolean,
): RlsApprovalDecider {
  if (!NAME.test(name) || name.length > MAX_NAME) {
    return fail(
      name,
      `is not a snake_case name of at most ${String(MAX_NAME)} characters`,
    );
  }
  if (
    typeof value !== "object" ||
    value === null ||
    !("table" in value && named(value.table))
  ) {
    return fail(name, "needs { table, requester }");
  }
  const text = (key: string): string | undefined => {
    const field: unknown = key in value ? Reflect.get(value, key) : undefined;
    if (field === undefined) {
      return undefined;
    }
    if (!named(field)) {
      return fail(name, `has a \`${key}\` that is not a non-empty string`);
    }
    return field;
  };
  const id = text("id");
  const idType = text("idType");
  const tenant = text("tenant");
  const resource = text("resource");
  if (idType !== undefined && !TYPE.test(idType)) {
    return fail(name, `has an idType that is not a type name: ${idType}`);
  }
  if (edgeTenant && tenant === undefined) {
    return fail(
      name,
      "needs `tenant`, the request's tenant column, because rls.approvals.managers walks the edges of one tenant",
    );
  }
  if (!edgeTenant && tenant !== undefined) {
    return fail(
      name,
      "sets `tenant`, but rls.approvals.managers has no tenant to walk by",
    );
  }
  const requester = checkedRequester(
    name,
    "requester" in value ? value.requester : undefined,
  );
  const match = checkedMatch(name, "match" in value ? value.match : undefined);
  return {
    table: value.table,
    requester,
    ...(id === undefined ? {} : { id }),
    ...(idType === undefined ? {} : { idType }),
    ...(tenant === undefined ? {} : { tenant }),
    ...(resource === undefined ? {} : { resource }),
    ...(match === undefined ? {} : { match }),
  };
}

/** The request rows, their requester and the `match` filter, over `t`. */
function requestRows(decider: RlsApprovalDecider): {
  readonly from: string;
  readonly requester: string;
  readonly match: string;
} {
  const table = quoteQualified(decider.table);
  const match = Object.entries(decider.match ?? {})
    .map(([column, expected]) =>
      typeof expected === "string"
        ? `\n      and t.${quoteIdent(column)} = ${quoteLiteral(expected)}`
        : `\n      and t.${quoteIdent(column)} in (${expected.map((one) => quoteLiteral(one)).join(", ")})`,
    )
    .join("");
  const by = decider.requester;
  if (typeof by === "string") {
    return { from: `${table} t`, requester: `t.${quoteIdent(by)}`, match };
  }
  return {
    from: `${table} t\n    join ${quoteQualified(by.table)} o on o.${quoteIdent(by.id ?? "id")} = t.${quoteIdent(by.column)}`,
    requester: `o.${quoteIdent(by.user)}`,
    match,
  };
}

/**
 * `rls.approvals.deciders`: per request table, the pair better-supabase's
 * leave, expenses and time-entries blocks take as `decider` and `deciderMany`.
 * The single form asks `permdock_request_approver_ids` for the request's
 * requester, tenant and resource. The set form walks down once from the caller
 * and from each delegator whose active cover the caller holds, so it answers
 * what the single form answers for each id without one walk per request. The
 * requester never decides their own request, and a caller decides only in a
 * tenant they are still a member of.
 */
export function approvalDecidersSql(
  ctx: RlsSqlContext,
  deciders: unknown,
  managers: RlsApprovalManagers | undefined,
  delegations: boolean,
): string {
  if (deciders === undefined) {
    return "";
  }
  if (managers === undefined) {
    throw configError(
      "PermDock CLI: rls.approvals.deciders needs rls.approvals.managers, the chain the deciders walk",
    );
  }
  if (
    typeof deciders !== "object" ||
    deciders === null ||
    Array.isArray(deciders)
  ) {
    throw configError(
      "PermDock CLI: rls.approvals.deciders must map a name to { table, requester }",
    );
  }
  const edges = managerEdges(managers);
  return Object.entries(deciders)
    .toSorted(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) =>
      deciderSql(
        ctx,
        name,
        checkedDecider(name, value, edges.tenant !== undefined),
        managers,
        delegations,
      ),
    )
    .join("");
}

function deciderSql(
  ctx: RlsSqlContext,
  name: string,
  decider: RlsApprovalDecider,
  managers: RlsApprovalManagers,
  delegations: boolean,
): string {
  const edges = managerEdges(managers);
  const me = subjectIdSql(ctx);
  const idType = decider.idType ?? "uuid";
  const id = `t.${quoteIdent(decider.id ?? "id")}`;
  const tenantType = tenantTypeOf(ctx);
  const rows = requestRows(decider);
  const tenant =
    decider.tenant === undefined
      ? undefined
      : `t.${quoteIdent(decider.tenant)}::${tenantType}`;
  const resource =
    decider.resource === undefined ? "null" : quoteLiteral(decider.resource);
  const root = rootScope(ctx.scopes);
  // The walk reads as the function owner, so it checks the caller still
  // belongs to the request's tenant; an employee row outlives a membership.
  const member =
    tenant === undefined || root === undefined
      ? ""
      : `\n      and ${tenant}::text in (select m.id::text from ${qualified(ctx, memberIdsHelper(root))}() m(id))`;
  const approverArgs = [
    rows.requester,
    ...(tenant === undefined ? [] : [tenant]),
    ...(delegations ? [`${resource}::text`] : []),
  ].join(", ");
  const single = qualified(ctx, deciderName(name));
  const many = qualified(ctx, deciderManyName(name));
  const sameTenant = (alias: string, other: string): string =>
    edges.tenant === undefined
      ? ""
      : ` and ${alias}.${edges.tenant} = ${other}.tenant`;
  const coverTenant =
    edges.tenant === undefined
      ? "d.tenant is null"
      : "(d.tenant is null or d.tenant::text = r.tenant::text)";
  const covers = delegations
    ? `
    union
    select distinct r.tenant, d.delegator
    from req r
    join ${qualified(ctx, "approval_delegations")} d on d.delegate = ${me}
    where d."from" <= now()
      and d."until" > now()
      and d.delegator <> ${me}
      and ${coverTenant}
      and d.permissions is null
      and (d.resources is null or ${resource}::text = any (d.resources))`
    : "";
  return `
-- approval deciders: whether the caller decides request p_id of ${decider.table}, as one of the requester's approvers
create or replace function ${single}(p_id ${idType})
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((
    select ${me} is not null
      and ${rows.requester} is distinct from ${me}
      and ${me} in (select ${qualified(ctx, REQUEST_APPROVER_IDS)}(${approverArgs}))
    from ${rows.from}
    where ${id} = p_id${rows.match}${member}
    limit 1
  ), false)
$$;
revoke execute on function ${single}(${idType}) from public, anon;
grant execute on function ${single}(${idType}) to authenticated;

-- approval deciders: the requests in p_ids of ${decider.table} the caller decides, one walk down from the caller and the delegators whose cover the caller holds
create or replace function ${many}(p_ids ${idType}[])
returns ${idType}[]
language sql
stable
security definer
set search_path = ''
as $$
  with recursive req (id, requester, tenant) as (
    select ${id}, ${rows.requester}, ${tenant ?? `null::${tenantType}`}
    from ${rows.from}
    where ${id} = any (p_ids)
      and ${me} is not null
      and ${rows.requester} is distinct from ${me}${rows.match}${member}
  ),
  seed (tenant, id) as (
    select distinct r.tenant, ${me}
    from req r${covers}
  ),
  down (tenant, id, depth, path) as (
    select s.tenant, m.${edges.user}, 1, array[s.id, m.${edges.user}]
    from seed s
    join ${edges.from} m on m.${edges.manager} = s.id${sameTenant("m", "s")}
    where m.${edges.user} is not null
    union all
    select d.tenant, m.${edges.user}, d.depth + 1, d.path || m.${edges.user}
    from down d
    join ${edges.from} m on m.${edges.manager} = d.id${sameTenant("m", "d")}
    where d.depth < ${String(MAX_MANAGER_LEVELS)}
      and m.${edges.user} is not null
      and not (m.${edges.user} = any (d.path))
  )
  select coalesce(array_agg(r.id), '{}')
  from req r
  where exists (
    select 1 from down d
    where d.id = r.requester${edges.tenant === undefined ? "" : " and d.tenant = r.tenant"}
  )
$$;
revoke execute on function ${many}(${idType}[]) from public, anon;
grant execute on function ${many}(${idType}[]) to authenticated;
`;
}
