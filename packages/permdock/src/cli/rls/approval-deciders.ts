import type { RlsSqlContext } from "../sql/context.ts";
import type {
  RlsApprovalDecider,
  RlsApprovalDeciderChain,
  RlsApprovalDeciderRequester,
  RlsApprovalManagerChain,
  RlsApprovalManagerRows,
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
import {
  REQUEST_APPROVER_IDS,
  REQUEST_APPROVER_IDS_BY_PERMISSION,
} from "./approval-chain.ts";
import {
  DEFAULT_WALK_DEPTH,
  activeRows,
  activeRowSql,
  coverPermissionSql,
  isManagerChained,
  managerEdges,
  managersTenant,
} from "./approval-managers.ts";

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
/**
 * The deepest chain walk, the bound `manager({ levels })` shares. A walk of 20
 * steps on a chain of 20 costs about twice one of 8 (decision 0102); 32 keeps a
 * mistyped depth from walking a whole table.
 */
const MAX_DECIDER_DEPTH = MAX_MANAGER_LEVELS;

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

/** Validates `chain`, which must name the table `requester` points at. */
function checkedChain(
  name: string,
  value: unknown,
  requester: RlsApprovalDeciderRequester,
  tenant: string | undefined,
): RlsApprovalDeciderChain | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (
    typeof value !== "object" ||
    value === null ||
    !("table" in value && named(value.table)) ||
    !("reportsTo" in value && named(value.reportsTo)) ||
    !("user" in value && named(value.user)) ||
    ("id" in value && value.id !== undefined && !named(value.id)) ||
    ("tenant" in value && value.tenant !== undefined && !named(value.tenant))
  ) {
    return fail(
      name,
      "has a `chain` that is not { table, reportsTo, user }, with optional `id`, `tenant` and `active`",
    );
  }
  const id = "id" in value && named(value.id) ? value.id : "id";
  if (
    typeof requester === "string" ||
    requester.table !== value.table ||
    (requester.id ?? "id") !== id
  ) {
    return fail(
      name,
      `walks \`chain\` from the requester's own row, so \`requester\` must be { column, table: '${value.table}', user } pointing at that table's id`,
    );
  }
  const chainTenant =
    "tenant" in value && named(value.tenant) ? value.tenant : undefined;
  if (tenant !== undefined && chainTenant === undefined) {
    return fail(
      name,
      "needs `chain.tenant`, so each step of the walk stays in its row's tenant",
    );
  }
  const active = activeRows(
    "active" in value ? value.active : undefined,
    `rls.approvals.deciders.${name}.chain.active`,
  );
  return {
    table: value.table,
    reportsTo: value.reportsTo,
    user: value.user,
    ...("id" in value && named(value.id) ? { id: value.id } : {}),
    ...(chainTenant === undefined ? {} : { tenant: chainTenant }),
    ...(active === undefined ? {} : { active }),
  };
}

/** Validates `permission`: a permission reference, of which only `key` counts. */
function checkedPermission(
  name: string,
  value: unknown,
): RlsApprovalDecider["permission"] {
  if (value === undefined) {
    return undefined;
  }
  if (
    typeof value !== "object" ||
    value === null ||
    !("key" in value && named(value.key))
  ) {
    return fail(
      name,
      "has a `permission` that is not a permission reference: pass one from the app's definitions, such as permissions.expense.approve",
    );
  }
  return { key: value.key };
}

/** Validates `depth`: a whole number from 1 to `MAX_DECIDER_DEPTH`. */
function checkedDepth(
  name: string,
  value: unknown,
  chain: boolean,
): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > MAX_DECIDER_DEPTH
  ) {
    return fail(
      name,
      `has a \`depth\` that is not a whole number from 1 to ${String(MAX_DECIDER_DEPTH)}`,
    );
  }
  if (!chain) {
    return fail(
      name,
      `sets \`depth\` without \`chain\` (here or in rls.approvals.managers): the user-edge walk is permdock_request_approver_ids, which stops at ${String(DEFAULT_WALK_DEPTH)} steps`,
    );
  }
  return value;
}

/** Validates one `rls.approvals.deciders` entry. */
function checkedDecider(
  name: string,
  value: unknown,
  edgeTenant: boolean,
  managersChain: boolean,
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
  const chain = checkedChain(
    name,
    "chain" in value ? value.chain : undefined,
    requester,
    tenant,
  );
  const depth = checkedDepth(
    name,
    "depth" in value ? value.depth : undefined,
    chain !== undefined || managersChain,
  );
  const permission = checkedPermission(
    name,
    "permission" in value ? value.permission : undefined,
  );
  return {
    table: value.table,
    requester,
    ...(id === undefined ? {} : { id }),
    ...(idType === undefined ? {} : { idType }),
    ...(tenant === undefined ? {} : { tenant }),
    ...(resource === undefined ? {} : { resource }),
    ...(permission === undefined ? {} : { permission }),
    ...(match === undefined ? {} : { match }),
    ...(chain === undefined ? {} : { chain }),
    ...(depth === undefined ? {} : { depth }),
  };
}

/** The request rows, their requester and the `match` filter, over `t`. */
function requestRows(decider: RlsApprovalDecider): {
  readonly from: string;
  readonly requester: string;
  readonly match: string;
  /** The requester's row id, for the object form. */
  readonly row?: string;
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
    row: `o.${quoteIdent(by.id ?? "id")}`,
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
  return Object.entries(deciders)
    .toSorted(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) =>
      deciderSql(
        ctx,
        name,
        checkedDecider(
          name,
          value,
          managersTenant(managers) !== undefined,
          isManagerChained(managers),
        ),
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
      : `\n      and ${tenant}::text = any(array(select m.id::text from ${qualified(ctx, memberIdsHelper(root))}() m(id)))`;
  const approverArgs = [
    rows.requester,
    ...(tenant === undefined ? [] : [tenant]),
    ...(delegations ? [`${resource}::text`] : []),
    ...(delegations && decider.permission !== undefined
      ? [quoteLiteral(decider.permission.key)]
      : []),
  ].join(", ");
  const approverIds = qualified(
    ctx,
    delegations && decider.permission !== undefined
      ? REQUEST_APPROVER_IDS_BY_PERMISSION
      : REQUEST_APPROVER_IDS,
  );
  const single = qualified(ctx, deciderName(name));
  const many = qualified(ctx, deciderManyName(name));
  const permission =
    decider.permission === undefined
      ? undefined
      : quoteLiteral(decider.permission.key);
  if ("chain" in decider && decider.chain !== undefined) {
    throw new Error(
      `rls.approvals.deciders.${name}.chain was removed; move it to rls.approvals.managers.chain`,
    );
  }
  const walked = isManagerChained(managers) ? managers.chain : undefined;
  if (walked !== undefined) {
    return chainDeciderSql(ctx, {
      decider,
      chain: walked,
      single,
      many,
      member,
      tenant,
      resource,
      permission,
      delegations,
      depth:
        decider.depth ??
        (isManagerChained(managers) ? managers.chain.depth : undefined),
    });
  }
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
      and ${coverPermissionSql("d", permission)}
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
      and ${me} in (select ${approverIds}(${approverArgs}))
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
    where d.depth < ${String(DEFAULT_WALK_DEPTH)}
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

/**
 * The decider pair of a `chain` entry. The set form walks up from each
 * request's requester row along `reportsTo`, at most `depth` steps with a cycle
 * guard, and resolves the rows it passes to their users only at the end, so a
 * requester or a manager without a user account passes the walk on. `active`
 * applies at that end too: an inactive manager passes the walk on and decides
 * nothing, and neither do their covers (decision 0104). A manager's user
 * decides, and so does a delegate inside an active cover of theirs for the
 * request's tenant and resource. The requester's own user never decides. The
 * single form asks the set form for its one id, so the two cannot disagree.
 */
function chainDeciderSql(
  ctx: RlsSqlContext,
  input: {
    readonly decider: RlsApprovalDecider;
    readonly chain: RlsApprovalDeciderChain | RlsApprovalManagerChain;
    readonly single: string;
    readonly many: string;
    readonly member: string;
    readonly tenant: string | undefined;
    readonly resource: string;
    /** The permission key as an SQL literal, for a cover limited to permissions. */
    readonly permission: string | undefined;
    readonly delegations: boolean;
    /** The chain's own `depth`, which the decider's `depth` overrides. */
    readonly depth: number | undefined;
  },
): string {
  const { decider, chain, single, many, member, tenant, resource } = input;
  const me = subjectIdSql(ctx);
  const idType = decider.idType ?? "uuid";
  const id = `t.${quoteIdent(decider.id ?? "id")}`;
  const tenantType = tenantTypeOf(ctx);
  const rows = requestRows(decider);
  const table = quoteQualified(chain.table);
  const cid = quoteIdent(chain.id ?? "id");
  const boss = quoteIdent(chain.reportsTo);
  const user = quoteIdent(chain.user);
  const depth = String(input.depth ?? DEFAULT_WALK_DEPTH);
  const sameTenant = (alias: string, other: string): string =>
    chain.tenant === undefined
      ? ""
      : ` and ${alias}.${quoteIdent(chain.tenant)} = ${other}.${quoteIdent(chain.tenant)}`;
  const rowsForm: RlsApprovalManagerRows = {
    table: chain.table,
    id: chain.id ?? "id",
    reportsTo: chain.reportsTo,
    user: chain.user,
    ...(chain.active === undefined ? {} : { active: chain.active }),
  };
  const active = activeRowSql(rowsForm, "b");
  // The requester's row: the row the request points at when it points at the
  // chain table, else the rows of the requester's user in the request's tenant.
  const requesterBy = decider.requester;
  const byRow =
    rows.row !== undefined &&
    typeof requesterBy !== "string" &&
    requesterBy.table === chain.table &&
    (requesterBy.id ?? "id") === (chain.id ?? "id");
  const startJoin = byRow
    ? `join ${table} s on s.${cid} = r.start`
    : `join ${table} s on s.${user} = r.requester${
        chain.tenant === undefined || tenant === undefined
          ? ""
          : ` and s.${quoteIdent(chain.tenant)}::${tenantType} = r.tenant`
      }`;
  const coverTenant =
    tenant === undefined
      ? "d.tenant is null"
      : "(d.tenant is null or d.tenant::text = r.tenant::text)";
  const covers = input.delegations
    ? `
        or exists (
          select 1 from ${qualified(ctx, "approval_delegations")} d
          where d.delegator = b.${user}
            and d.delegate = ${me}
            and d."from" <= now()
            and d."until" > now()
            and ${coverTenant}
            and ${coverPermissionSql("d", input.permission)}
            and (d.resources is null or ${resource}::text = any (d.resources))
        )`
    : "";
  return `
-- approval deciders: the requests in p_ids of ${decider.table} the caller decides, walking each requester's row up ${chain.reportsTo} of ${chain.table}
create or replace function ${many}(p_ids ${idType}[])
returns ${idType}[]
language sql
stable
security definer
set search_path = ''
as $$
  with recursive req (id, requester, start, tenant) as (
    select ${id}, ${rows.requester}, ${byRow ? (rows.row ?? "null") : "null"}, ${tenant ?? `null::${tenantType}`}
    from ${rows.from}
    where ${id} = any (p_ids)
      and ${me} is not null
      and ${rows.requester} is distinct from ${me}${rows.match}${member}
  ),
  up (req, id, depth, path) as (
    select r.id, b.${cid}, 1, array[s.${cid}, b.${cid}]
    from req r
    ${startJoin}
    join ${table} b on b.${cid} = s.${boss}${sameTenant("b", "s")}
    where b.${cid} <> s.${cid}
    union all
    select u.req, b.${cid}, u.depth + 1, u.path || b.${cid}
    from up u
    join ${table} m on m.${cid} = u.id
    join ${table} b on b.${cid} = m.${boss}${sameTenant("b", "m")}
    where u.depth < ${depth}
      and not (b.${cid} = any (u.path))
  )
  select coalesce(array_agg(r.id), '{}')
  from req r
  where exists (
    select 1
    from up u
    join ${table} b on b.${cid} = u.id
    where u.req = r.id
      and b.${user} is not null${active}
      and b.${user} is distinct from r.requester
      and (b.${user} = ${me}${covers})
  )
$$;
revoke execute on function ${many}(${idType}[]) from public, anon;
grant execute on function ${many}(${idType}[]) to authenticated;

-- approval deciders: whether the caller decides request p_id of ${decider.table}, as the set form answers for it
create or replace function ${single}(p_id ${idType})
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(p_id = any (${many}(array[p_id])), false)
$$;
revoke execute on function ${single}(${idType}) from public, anon;
grant execute on function ${single}(${idType}) to authenticated;
`;
}
