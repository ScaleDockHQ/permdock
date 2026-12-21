import type { RlsSqlContext } from "../sql/context.ts";
import type { RlsApprovalsAdopt } from "../types.ts";

import { APPROVAL_REQUEST_SCHEMA } from "../../approvals/request-schema.ts";
import { SQL_HELPER_DEFS } from "../../supabase/sql-helpers.ts";
import { configError } from "../core/errors.ts";
import { memberIdsHelper } from "../sql/names.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { liveSessionPolicySql, subjectIdSql } from "../sql/subject.ts";
import { approvalChainSql } from "./approval-chain.ts";
import { approvalDecidersSql } from "./approval-deciders.ts";
import { approverExcludedSql, APPROVER_EXCLUDED } from "./approval-excludes.ts";
import {
  APPROVES,
  MANAGES_FOR,
  approvalManagersSql,
  coverPermissionSql,
  checkedManagers,
} from "./approval-managers.ts";
import { approvalPoliciesSql } from "./approval-policies.ts";
import { approverRequestIdsSql } from "./approval-request-ids.ts";
import { approvalSetsSql } from "./approval-sets.ts";
import {
  PERMISSION_HELPERS,
  checkName,
  permittedByPermissionHelper,
} from "./permission-keys.ts";
import { ACTOR_MAY_WRITE } from "./policies.ts";

/**
 * `rls.approvals`' approver check; better-supabase's `isApprover` template
 * calls it.
 */
export const IS_APPROVER: string = SQL_HELPER_DEFS.isApprover.name;

/**
 * The objects `rls.approvals` adds. Names are part of the SQL contract
 * `supabaseApprovalStore` calls.
 */
const APPROVAL_STORE = {
  table: "approval_requests",
  open: "permdock_approval_open",
  get: "permdock_approval_get",
  resolve: "permdock_approval_resolve",
  consume: "permdock_approval_consume",
  list: "permdock_approval_list",
  expire: "permdock_approval_expire",
  cancel: "permdock_approval_cancel",
  isApprover: IS_APPROVER,
  /**
   * The two-argument check `permdock_approves` falls back to for non-manager
   * leaves.
   */
  isApproverBase: "permdock_is_approver_base",
} as const;

/** `body` as the row's filter columns hold it. */
const COLUMNS = `p_request ->> 'token',
    p_request,
    p_request ->> 'status',
    p_request #>> '{subject,principal,tenant}',
    p_request #>> '{subject,principal,id}',
    p_request #>> '{subject,actor,id}',
    p_request #>> '{subject,session}',
    coalesce(jsonb_array_length(p_request -> 'approvals'), 0),
    p_request ->> 'createdAt',
    (p_request ->> 'expiresAt')::timestamptz,
    (p_request ->> 'consumedAt')::timestamptz`;

/** The `ApprovalListFilter` in `p_filter`, over the row aliased `a`. */
const FILTER = `(p_filter ->> 'status' is null or a.status = p_filter ->> 'status')
    and (p_filter ->> 'tenant' is null or a.tenant = p_filter ->> 'tenant')
    and (p_filter ->> 'principalId' is null or a.principal_id = p_filter ->> 'principalId')
    and (p_filter ->> 'actorId' is null or a.actor_id = p_filter ->> 'actorId')
    and (p_filter ->> 'session' is null or a.session = p_filter ->> 'session')`;

function serverOnly(fn: string, args: string): string {
  return `revoke execute on function ${fn}(${args}) from public, anon, authenticated;`;
}

const BODY_CHECK = `${APPROVAL_STORE.table}_body_schema`;

/**
 * `rls.jsonSchema: true`: a pg_jsonschema check that `body` matches
 * `approval-request-v1.json`, added `not valid` and then validated.
 */
function bodySchemaSql(
  table: string,
  body = "body",
  check = BODY_CHECK,
): string {
  const statements = [
    "create schema if not exists extensions;",
    "create extension if not exists pg_jsonschema with schema extensions;",
    `alter table ${table} drop constraint if exists "${check}";`,
    `alter table ${table} add constraint "${check}" check (extensions.jsonb_matches_schema(${quoteLiteral(JSON.stringify(APPROVAL_REQUEST_SCHEMA))}::json, ${body})) not valid;`,
    `alter table ${table} validate constraint "${check}";`,
  ];
  return `\n-- approval store: body matches schemas/approval-request-v1.json through pg_jsonschema\n${statements.join("\n")}\n`;
}

/**
 * The approval store (`rls.approvals`): one table of `ApprovalRequest` bodies
 * with the columns a list filters on, and one `security definer` function per
 * `ApprovalStore` method, each one atomic statement. No client role may read
 * the table or execute the functions: approvals are opened and resolved by the
 * server, which grants its own role.
 */
export function approvalStoreSql(
  ctx: RlsSqlContext,
  jsonSchema = false,
): string {
  const table = qualified(ctx, APPROVAL_STORE.table);
  const fn = (name: string): string => qualified(ctx, name);
  const index = (name: string): string => `"${APPROVAL_STORE.table}_${name}"`;
  return `-- approval store: ApprovalRequest bodies, opened, resolved and consumed through the functions below; supabaseApprovalStore calls them
create table if not exists ${table} (
  token text primary key,
  body jsonb not null,
  status text not null check (status in ('pending', 'approved', 'rejected', 'expired')),
  tenant text,
  principal_id text,
  actor_id text,
  session text,
  approvals integer not null default 0,
  created_at text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz
);
create index if not exists ${index("page")} on ${table} (created_at collate "C", token collate "C");
-- only open requests expire, so the index holds them alone
create index if not exists ${index("pending_expires")} on ${table} (expires_at) where status = 'pending';
alter table ${table} enable row level security;
revoke all on table ${table} from anon, authenticated, public;
${jsonSchema ? bodySchemaSql(table) : ""}
-- open a request; a repeated ask keeps the open record and replaces only an expired one
create or replace function ${fn(APPROVAL_STORE.open)}(p_request jsonb)
returns void
language sql
volatile
security definer
set search_path = ''
as $$
  insert into ${table} as a (token, body, status, tenant, principal_id, actor_id, session, approvals, created_at, expires_at, consumed_at)
  values (
    ${COLUMNS}
  )
  on conflict (token) do update
    set body = excluded.body, status = excluded.status, tenant = excluded.tenant,
      principal_id = excluded.principal_id, actor_id = excluded.actor_id, session = excluded.session,
      approvals = excluded.approvals, created_at = excluded.created_at,
      expires_at = excluded.expires_at, consumed_at = excluded.consumed_at
    where a.status = 'expired' or a.expires_at <= now()
$$;
${serverOnly(fn(APPROVAL_STORE.open), "jsonb")}

create or replace function ${fn(APPROVAL_STORE.get)}(p_token text)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select a.body from ${table} a where a.token = p_token
$$;
${serverOnly(fn(APPROVAL_STORE.get), "text")}

-- write a verdict over the record it was computed from: still pending, unexpired, with p_seen approvals
create or replace function ${fn(APPROVAL_STORE.resolve)}(p_token text, p_next jsonb, p_seen integer)
returns jsonb
language sql
volatile
security definer
set search_path = ''
as $$
  update ${table} a
  set body = p_next,
    status = p_next ->> 'status',
    approvals = coalesce(jsonb_array_length(p_next -> 'approvals'), 0)
  where a.token = p_token
    and a.status = 'pending'
    and a.expires_at > now()
    and a.approvals = p_seen
  returning a.body
$$;
${serverOnly(fn(APPROVAL_STORE.resolve), "text, jsonb, integer")}

-- consume an approved, unexpired, unconsumed request once
create or replace function ${fn(APPROVAL_STORE.consume)}(p_token text, p_now text)
returns jsonb
language sql
volatile
security definer
set search_path = ''
as $$
  update ${table} a
  set consumed_at = p_now::timestamptz,
    body = a.body || jsonb_build_object('consumedAt', p_now)
  where a.token = p_token
    and a.status = 'approved'
    and a.consumed_at is null
    and a.expires_at > p_now::timestamptz
  returning a.body
$$;
${serverOnly(fn(APPROVAL_STORE.consume), "text, text")}

-- one page in (createdAt, token) order after the cursor position
create or replace function ${fn(APPROVAL_STORE.list)}(p_filter jsonb, p_after_created text, p_after_token text, p_limit integer)
returns setof jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select a.body
  from ${table} a
  where ${FILTER}
    and (p_after_created is null
      or (a.created_at collate "C", a.token collate "C") > (p_after_created collate "C", p_after_token collate "C"))
  order by a.created_at collate "C", a.token collate "C"
  limit p_limit
$$;
${serverOnly(fn(APPROVAL_STORE.list), "jsonb, text, text, integer")}

create or replace function ${fn(APPROVAL_STORE.expire)}(p_now text)
returns integer
language sql
volatile
security definer
set search_path = ''
as $$
  with expired as (
    update ${table} a
    set status = 'expired', body = a.body || '{"status":"expired"}'::jsonb
    where a.status = 'pending' and a.expires_at <= p_now::timestamptz
    returning 1
  )
  select count(*)::integer from expired
$$;
${serverOnly(fn(APPROVAL_STORE.expire), "text")}

-- reject every pending request the filter matches, as system:<by>
create or replace function ${fn(APPROVAL_STORE.cancel)}(p_filter jsonb, p_by text, p_note text, p_now text)
returns integer
language sql
volatile
security definer
set search_path = ''
as $$
  with cancelled as (
    update ${table} a
    set status = 'rejected',
      body = (a.body - 'note') || jsonb_strip_nulls(jsonb_build_object(
        'status', 'rejected', 'resolvedAt', p_now, 'resolvedBy', 'system:' || p_by, 'note', p_note
      ))
    where a.status = 'pending'
      and ${FILTER.replaceAll("\n    ", "\n      ")}
    returning 1
  )
  select count(*)::integer from cancelled
$$;
${serverOnly(fn(APPROVAL_STORE.cancel), "jsonb, text, text, text")}
`;
}

/**
 * `permdock_is_approver(p_approvers jsonb, p_tenant text default null)`, or
 * with `rls.approvals.managers` its base `permdock_is_approver_base`: true when
 * the signed-in user matches the serialised approvers of a request
 * (`approvers.by`), for policies on the app's own approval views. A list needs
 * every item and `any-of` one of them; `user` compares the user id and
 * `holder(permission)` reads `permitted_<root>_ids_by_permission` in
 * `p_tenant`, or `permdock_has_permission` without one. Role, relation and
 * other grantee approvers need facts the database does not hold for every
 * membership source, so they match nobody.
 */
function isApproverSql(ctx: RlsSqlContext, managers = false): string {
  // With managers, `permdock_is_approver` is the manager-aware three-argument
  // form that `approvalManagersSql` writes; this is its base for other leaves.
  const fn = qualified(
    ctx,
    managers ? APPROVAL_STORE.isApproverBase : APPROVAL_STORE.isApprover,
  );
  const exposure = managers
    ? `revoke execute on function ${fn}(jsonb, text) from public, anon, authenticated;`
    : `revoke execute on function ${fn}(jsonb, text) from public, anon;
grant execute on function ${fn}(jsonb, text) to authenticated;`;
  const root = ctx.scopes[0]?.name;
  // An `excluding` approver is { kind, by, excludes, on }: `on` is the row the
  // request is about, which the caller sets; the user must clear every selector.
  const excluding =
    ctx.approvalExcludes === undefined
      ? ""
      : `
    when 'excluding' then
      if ${qualified(ctx, APPROVER_EXCLUDED)}(p_approvers -> 'excludes', p_approvers ->> 'on') then
        return false;
      end if;
      return ${fn}(p_approvers -> 'by', p_tenant);`;
  const inTenant =
    root === undefined
      ? "false"
      : `exists (
          select 1
          from ${qualified(ctx, checkName(permittedByPermissionHelper(root)))}(p_approvers ->> 'permission') i(id)
          where i.id::text = p_tenant
        )`;
  return `
-- approvers: whether the signed-in user matches a request's approvers.by; policies on approval views call it
create or replace function ${fn}(p_approvers jsonb, p_tenant text default null)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_item jsonb;
  v_user text := ${subjectIdSql(ctx)}::text;
begin
  if coalesce(v_user, '') = '' or p_approvers is null then
    return false;
  end if;
  if jsonb_typeof(p_approvers) = 'array' then
    if jsonb_array_length(p_approvers) = 0 then
      return false;
    end if;
    for v_item in select value from jsonb_array_elements(p_approvers) loop
      if not ${fn}(v_item, p_tenant) then
        return false;
      end if;
    end loop;
    return true;
  end if;
  if jsonb_typeof(p_approvers) <> 'object' then
    return false;
  end if;
  case p_approvers ->> 'kind'
    when 'user' then
      return coalesce(p_approvers ->> 'id' = v_user, false);
    when 'permission' then
      if p_tenant is null then
        return coalesce(${qualified(ctx, PERMISSION_HELPERS.has)}(p_approvers ->> 'permission'), false);
      end if;
      return ${inTenant};
    when 'any-of' then
      if jsonb_typeof(p_approvers -> 'of') <> 'array' then
        return false;
      end if;
      for v_item in select value from jsonb_array_elements(p_approvers -> 'of') loop
        if ${fn}(v_item, p_tenant) then
          return true;
        end if;
      end loop;
      return false;${excluding}
    else
      return false;
  end case;
end;
$$;
${exposure}
`;
}

function excludedSql(ctx: RlsSqlContext): string {
  return ctx.approvalExcludes === undefined ? "" : approverExcludedSql(ctx);
}

/**
 * Everything `rls.approvals` writes: the generated or adopted store, the
 * approver check, with `managers` the manager walk, with `delegations: true`
 * the covers, with `tenantPolicies` the tenant approval policies, and the
 * approver check as a set, `permdock_approver_request_ids`. With
 * `actorMayWrite`, the covers' write policies call
 * `permdock_actor_may_write()`.
 */
export function approvalsSql(
  ctx: RlsSqlContext,
  approvals: boolean | RlsApprovalsAdopt | undefined,
  jsonSchema: boolean,
  actorMayWrite = false,
): string | undefined {
  if (approvals === undefined || approvals === false) {
    return undefined;
  }
  if (approvals === true) {
    return (
      approvalStoreSql(ctx, jsonSchema) +
      excludedSql(ctx) +
      isApproverSql(ctx) +
      approvalSetsSql(ctx, { delegations: false }) +
      approverRequestIdsSql(ctx, { managers: false, delegations: false })
    );
  }
  const { table, delegations, tenantPolicies, managers } = approvals;
  if (delegations !== undefined && typeof delegations !== "boolean") {
    throw new TypeError(
      "PermDock CLI: rls.approvals.delegations must be a boolean",
    );
  }
  if (approvals.store !== undefined && typeof approvals.store !== "boolean") {
    throw new TypeError("PermDock CLI: rls.approvals.store must be a boolean");
  }
  let store: string;
  if (approvals.store === false) {
    const adopted = (
      ["table", "token", "body", "open", "schema", "mirror"] as const
    ).find((key) => approvals[key] !== undefined);
    if (adopted !== undefined) {
      throw configError(
        `PermDock CLI: rls.approvals.${adopted} configures the approval store, which rls.approvals.store: false leaves out`,
      );
    }
    store = "";
  } else if (table === undefined) {
    const adoptOnly = (
      ["token", "body", "open", "schema", "mirror"] as const
    ).find((key) => approvals[key] !== undefined);
    if (adoptOnly !== undefined) {
      throw configError(
        `PermDock CLI: rls.approvals.${adoptOnly} adopts a table; set rls.approvals.table too`,
      );
    }
    store = approvalStoreSql(ctx, jsonSchema);
  } else {
    store = adoptedApprovalStoreSql(ctx, { ...approvals, table }, jsonSchema);
  }
  return (
    store +
    excludedSql(ctx) +
    isApproverSql(ctx, managers !== undefined) +
    (managers === undefined
      ? ""
      : approvalManagersSql(
          ctx,
          managers,
          qualified(ctx, APPROVAL_STORE.isApprover),
          qualified(ctx, APPROVAL_STORE.isApproverBase),
          delegations === true,
        )) +
    (delegations === true
      ? approvalDelegationsSql(ctx, actorMayWrite, managers !== undefined)
      : "") +
    (delegations === true || managers !== undefined
      ? requestApproversSql(ctx)
      : "") +
    (tenantPolicies === undefined
      ? ""
      : approvalPoliciesSql(ctx, tenantPolicies, actorMayWrite)) +
    approvalSetsSql(ctx, {
      delegations: delegations === true,
      ...(managers === undefined ? {} : { managers }),
    }) +
    (managers === undefined
      ? ""
      : approvalChainSql(
          ctx,
          checkedManagers(managers, ctx),
          delegations === true,
          Object.values(approvals.deciders ?? {}).some(
            (decider: unknown) =>
              typeof decider === "object" &&
              decider !== null &&
              "permission" in decider &&
              decider.permission !== undefined,
          ),
        )) +
    approvalDecidersSql(
      ctx,
      approvals.deciders,
      managers === undefined ? undefined : checkedManagers(managers, ctx),
      delegations === true,
    ) +
    approverRequestIdsSql(ctx, {
      managers: managers !== undefined,
      delegations: delegations === true,
    })
  );
}

/**
 * The objects `rls.approvals.delegations` adds; `tableApprovalDelegationSource`
 * reads the table.
 */
/**
 * `permdock_is_approver` with the permission the caller decides, so a cover
 * limited to `permissions` that lists it counts. Written with `delegations`.
 */
const IS_APPROVER_BY_PERMISSION = "permdock_is_approver_by_permission";

const DELEGATIONS = {
  table: "approval_delegations",
  covers: "permdock_cover_approves",
} as const;

/**
 * `rls.approvals.delegations`: one table of out-of-office covers that a user
 * writes for themselves, and a four-argument `permdock_is_approver` that also
 * answers for a delegate inside an active cover. With `managers`, the signed-in
 * user's own check is `permdock_approves`, and a cover passes on a `manager`
 * leaf when the delegator manages the requester. One hop: a cover is checked
 * against the delegator's own approver rights, never the delegator's covers. A
 * delegator who is the requester never counts. A `holder()` approver through a
 * cover needs `rls.mode: "database"`, where the `_for` helpers exist; in `jwt`
 * mode only `user()` approvers pass.
 */
export function approvalDelegationsSql(
  ctx: RlsSqlContext,
  actorMayWrite = false,
  managers = false,
): string {
  const table = qualified(ctx, DELEGATIONS.table);
  const fn = qualified(ctx, APPROVAL_STORE.isApprover);
  const covers = qualified(ctx, DELEGATIONS.covers);
  const byPermission = qualified(ctx, IS_APPROVER_BY_PERMISSION);
  const user = ctx.dialect === "supabase" ? "uuid" : "text";
  const me = `${subjectIdSql(ctx)}::text`;
  // A column default may not hold a subquery.
  const defaultMe = subjectIdSql(ctx).replace(/^\(select (.+)\)$/su, "$1");
  const root = ctx.scopes[0]?.name;
  const member = (tenant: string): string =>
    root === undefined
      ? "false"
      : `${tenant} = any(array(select m.id::text from ${qualified(ctx, memberIdsHelper(root))}() m(id)))`;
  const database = ctx.authorize === "database";
  const holderGlobal = database
    ? `coalesce(${qualified(ctx, PERMISSION_HELPERS.hasFor)}(p_delegator, p_approvers ->> 'permission'), false)`
    : "false";
  const holderTenant =
    database && root !== undefined
      ? `exists (
          select 1
          from ${qualified(ctx, checkName(`${permittedByPermissionHelper(root)}_for`))}(p_delegator, p_approvers ->> 'permission') i(id)
          where i.id::text = p_tenant
        )`
      : "false";
  const policy = (name: string): string =>
    quoteIdent(`${DELEGATIONS.table}_${name}`);
  const managerCase = managers
    ? `
    when 'manager' then
      v_levels := coalesce(p_approvers -> 'levels', '1'::jsonb);
      if jsonb_typeof(v_levels) <> 'number' or v_levels::text !~ '^[0-9]{1,2}$' then
        return false;
      end if;
      return coalesce(${qualified(ctx, MANAGES_FOR)}(p_delegator::text, p_requester, v_levels::text::integer, p_tenant), false);`
    : "";
  const meTyped = `${subjectIdSql(ctx)}::${user}`;
  const mine = `delegator = ${meTyped}`;
  const own = `${mine} and (tenant is null or ${member("tenant")})`;
  return `
-- approval delegations: out-of-office covers a user writes for themselves; tableApprovalDelegationSource and permdock_is_approver read them
create table if not exists ${table} (
  id text primary key default gen_random_uuid()::text,
  delegator ${user} not null default (${defaultMe})::${user},
  delegate ${user} not null,
  tenant text,
  permissions text[],
  resources text[],
  "from" timestamptz not null default now(),
  "until" timestamptz not null,
  created_at timestamptz not null default now(),
  constraint ${quoteIdent(`${DELEGATIONS.table}_window`)} check ("from" < "until"),
  constraint ${quoteIdent(`${DELEGATIONS.table}_distinct`)} check (delegator <> delegate)
);
create index if not exists ${quoteIdent(`${DELEGATIONS.table}_delegate`)} on ${table} (delegate, "until");
create index if not exists ${quoteIdent(`${DELEGATIONS.table}_delegator`)} on ${table} (delegator, "until");
alter table ${table} enable row level security;
revoke all on table ${table} from anon, public;
grant select, insert, update, delete on table ${table} to authenticated;
drop policy if exists ${policy("read")} on ${table};
create policy ${policy("read")} on ${table}
  for select to authenticated
  using (delegator = ${meTyped} or delegate = ${meTyped});
drop policy if exists ${policy("insert")} on ${table};
create policy ${policy("insert")} on ${table}
  for insert to authenticated
  with check (${own});
drop policy if exists ${policy("update")} on ${table};
create policy ${policy("update")} on ${table}
  for update to authenticated
  using (${mine})
  with check (${own});
drop policy if exists ${policy("delete")} on ${table};
create policy ${policy("delete")} on ${table}
  for delete to authenticated
  using (${mine});${liveSessionPolicySql(ctx, table, DELEGATIONS.table)}${
    actorMayWrite
      ? `
drop policy if exists ${policy("insert_read_only_actors")} on ${table};
create policy ${policy("insert_read_only_actors")} on ${table}
  as restrictive for insert to authenticated
  with check ((select ${qualified(ctx, ACTOR_MAY_WRITE)}()));
drop policy if exists ${policy("update_read_only_actors")} on ${table};
create policy ${policy("update_read_only_actors")} on ${table}
  as restrictive for update to authenticated
  using ((select ${qualified(ctx, ACTOR_MAY_WRITE)}()))
  with check ((select ${qualified(ctx, ACTOR_MAY_WRITE)}()));
drop policy if exists ${policy("delete_read_only_actors")} on ${table};
create policy ${policy("delete_read_only_actors")} on ${table}
  as restrictive for delete to authenticated
  using ((select ${qualified(ctx, ACTOR_MAY_WRITE)}()));`
      : ""
  }

-- approval delegations: whether a delegator's own rights match approvers.by; only permdock_is_approver calls it
create or replace function ${covers}(p_delegator ${user}, p_approvers jsonb, p_tenant text, p_requester text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_item jsonb;${managers ? "\n  v_levels jsonb;" : ""}
begin
  if p_delegator is null or p_approvers is null then
    return false;
  end if;
  if jsonb_typeof(p_approvers) = 'array' then
    if jsonb_array_length(p_approvers) = 0 then
      return false;
    end if;
    for v_item in select value from jsonb_array_elements(p_approvers) loop
      if not ${covers}(p_delegator, v_item, p_tenant, p_requester) then
        return false;
      end if;
    end loop;
    return true;
  end if;
  if jsonb_typeof(p_approvers) <> 'object' then
    return false;
  end if;
  case p_approvers ->> 'kind'
    when 'user' then
      return coalesce(p_approvers ->> 'id' = p_delegator::text, false);
    when 'permission' then
      if p_tenant is null then
        return ${holderGlobal};
      end if;
      return ${holderTenant};${managerCase}
    when 'any-of' then
      if jsonb_typeof(p_approvers -> 'of') <> 'array' then
        return false;
      end if;
      for v_item in select value from jsonb_array_elements(p_approvers -> 'of') loop
        if ${covers}(p_delegator, v_item, p_tenant, p_requester) then
          return true;
        end if;
      end loop;
      return false;
    else
      return false;
  end case;
end;
$$;
revoke execute on function ${covers}(${user}, jsonb, text, text) from public, anon, authenticated;

-- approvers with covers: the signed-in user, or a delegate inside an active cover of a delegator who is not the requester; a cover limited to permissions counts when it lists p_permission
create or replace function ${byPermission}(p_approvers jsonb, p_tenant text, p_requester text, p_resource text, p_permission text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_delegator ${user};
  v_user text := ${me};
begin
  if ${managers ? `${qualified(ctx, APPROVES)}(p_approvers, p_tenant, p_requester)` : `${fn}(p_approvers, p_tenant)`} then
    return true;
  end if;
  if coalesce(v_user, '') = '' or coalesce(p_requester, '') = '' or v_user = p_requester then
    return false;
  end if;
  if p_tenant is not null and not (${member("p_tenant")}) then
    return false;
  end if;
  for v_delegator in
    select d.delegator
    from ${table} d
    where d.delegate = v_user::${user}
      and d.delegator::text <> v_user
      and d.delegator::text <> p_requester
      and d."from" <= now()
      and now() < d."until"
      and (d.tenant is null or d.tenant = p_tenant)
      and ${coverPermissionSql("d", "p_permission")}
      and (d.resources is null or p_resource = any (d.resources))
  loop
    if ${covers}(v_delegator, p_approvers, p_tenant, p_requester) then
      return true;
    end if;
  end loop;
  return false;
end;
$$;
revoke execute on function ${byPermission}(jsonb, text, text, text, text) from public, anon;
grant execute on function ${byPermission}(jsonb, text, text, text, text) to authenticated;

-- approvers with covers: the four-argument check, which counts only covers that hold no permission list
create or replace function ${fn}(p_approvers jsonb, p_tenant text, p_requester text, p_resource text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select ${byPermission}(p_approvers, p_tenant, p_requester, p_resource, null)
$$;
revoke execute on function ${fn}(jsonb, text, text, text) from public, anon;
grant execute on function ${fn}(jsonb, text, text, text) to authenticated;
`;
}

function requestApproversSql(ctx: RlsSqlContext): string {
  const fn = qualified(ctx, APPROVAL_STORE.isApprover);
  return `
-- approvers with the current step: the four-argument check over p_approvers and the step's users, manager and permission
create or replace function ${fn}(p_approvers jsonb, p_tenant text, p_requester text, p_resource text, p_request_approvers jsonb)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select ${fn}(
    jsonb_build_object(
      'kind', 'any-of',
      'of',
      case when p_approvers is null then '[]'::jsonb else jsonb_build_array(p_approvers) end
        || case
          when jsonb_typeof(p_request_approvers -> 'users') = 'array' then coalesce(
            (select jsonb_agg(jsonb_build_object('kind', 'user', 'id', u.id)) from jsonb_array_elements_text(p_request_approvers -> 'users') u(id)),
            '[]'::jsonb
          )
          else '[]'::jsonb
        end
        || case when p_request_approvers -> 'manager' = 'true'::jsonb then '[{"kind": "manager"}]'::jsonb else '[]'::jsonb end
        || case
          when jsonb_typeof(p_request_approvers -> 'permission') = 'string'
            then jsonb_build_array(jsonb_build_object('kind', 'permission', 'permission', p_request_approvers ->> 'permission'))
          else '[]'::jsonb
        end
    ),
    p_tenant,
    p_requester,
    p_resource
  )
$$;
revoke execute on function ${fn}(jsonb, text, text, text, jsonb) from public, anon;
grant execute on function ${fn}(jsonb, text, text, text, jsonb) to authenticated;
`;
}

/**
 * The request fields an adopted table may mirror into its own columns, as SQL
 * over a body.
 */
const MIRRORS = {
  status: (body: string) => `${body} ->> 'status'`,
  permission: (body: string) => `${body} ->> 'permission'`,
  tenant: (body: string) => `${body} #>> '{subject,principal,tenant}'`,
  principalId: (body: string) => `${body} #>> '{subject,principal,id}'`,
  actorId: (body: string) => `${body} #>> '{subject,actor,id}'`,
  session: (body: string) => `${body} #>> '{subject,session}'`,
  approvals: (body: string) =>
    `coalesce(jsonb_array_length(${body} -> 'approvals'), 0)`,
  createdAt: (body: string) => `${body} ->> 'createdAt'`,
  expiresAt: (body: string) => `${body} ->> 'expiresAt'`,
  resolvedAt: (body: string) => `${body} ->> 'resolvedAt'`,
  resolvedBy: (body: string) => `${body} ->> 'resolvedBy'`,
  consumedAt: (body: string) => `${body} ->> 'consumedAt'`,
} as const satisfies Record<
  keyof NonNullable<RlsApprovalsAdopt["mirror"]>,
  (body: string) => string
>;

type Mirror = readonly (readonly [
  column: string,
  field: keyof typeof MIRRORS,
])[];

function mirrorsOf(adopt: RlsApprovalsAdopt): Mirror {
  const out: [string, keyof typeof MIRRORS][] = [];
  for (const [field, column] of Object.entries(adopt.mirror ?? {})) {
    if (!Object.hasOwn(MIRRORS, field)) {
      throw configError(
        `PermDock CLI: rls.approvals.mirror.${field} is not a request field; use ${Object.keys(MIRRORS).join(", ")}`,
      );
    }
    if (typeof column !== "string") {
      throw new TypeError(
        `PermDock CLI: rls.approvals.mirror.${field} must be a column name`,
      );
    }
    // SAFETY: Object.hasOwn checked the field is a key of MIRRORS above.
    out.push([column, field as keyof typeof MIRRORS]);
  }
  return out;
}

/**
 * One row of `table` from `values` (column, SQL), each converted to the
 * column's own type.
 */
function populate(
  table: string,
  values: readonly (readonly [column: string, sql: string])[],
): string {
  const object = values
    .map(([column, sql]) => `${quoteLiteral(column)}, ${sql}`)
    .join(", ");
  return `pg_catalog.jsonb_populate_record(null::${table}, pg_catalog.jsonb_build_object(${object}))`;
}

/** The mirrored columns' values for the request `body`. */
function mirrorRow(table: string, mirror: Mirror, body: string): string {
  return populate(
    table,
    mirror.map(([column, field]) => [column, MIRRORS[field](body)] as const),
  );
}

/**
 * `, (<mirrored columns>) = (select …)` for an update that writes `body`; empty
 * without mirrors.
 */
function mirrorSet(table: string, mirror: Mirror, body: string): string {
  if (mirror.length === 0) {
    return "";
  }
  const columns = mirror.map(([column]) => quoteIdent(column));
  const picked = columns.map((column) => `r.${column}`).join(", ");
  const target =
    columns.length === 1 ? (columns[0] ?? "") : `(${columns.join(", ")})`;
  return `,\n    ${target} = (select ${picked} from ${mirrorRow(table, mirror, body)} r)`;
}

/**
 * The approval store over a table the app already has (`rls.approvals: { table,
 * token?, body?, mirror? }`): the same `permdock_approval_*` functions, reading
 * every field from the request body in `body`, keyed by the text column
 * `token`, and copying the fields `mirror` names into the app's own columns,
 * converted to their types, on every write. The table's grants and policies
 * stay the app's.
 */
export function adoptedApprovalStoreSql(
  ctx: RlsSqlContext,
  adopt: RlsApprovalsAdopt & { readonly table: string },
  jsonSchema = false,
): string {
  const table = quoteQualified(adopt.table);
  const base = adopt.table.split(".").at(-1) ?? adopt.table;
  const token = quoteIdent(adopt.token ?? "token");
  const body = quoteIdent(adopt.body ?? "body");
  const mirror = mirrorsOf(adopt);
  for (const [column] of mirror) {
    if (
      column === (adopt.token ?? "token") ||
      column === (adopt.body ?? "body")
    ) {
      throw configError(
        `PermDock CLI: rls.approvals.mirror names the ${column} column, which already holds the token or the body`,
      );
    }
  }
  const open = adopt.open ?? "insert";
  if (open !== "insert" && open !== "attach") {
    throw configError(
      `PermDock CLI: rls.approvals.open must be 'insert' or 'attach', got '${String(open)}'`,
    );
  }
  const schema = adopt.schema;
  if (schema !== undefined && (typeof schema !== "string" || schema === "")) {
    throw configError(
      "PermDock CLI: rls.approvals.schema must be a schema name",
    );
  }
  const fn = (name: string): string =>
    schema === undefined
      ? qualified(ctx, name)
      : `${quoteIdent(schema)}.${name}`;
  const index = (name: string): string =>
    quoteIdent(`${base}_permdock_${name}`);
  const status = `a.${body} ->> 'status'`;
  const expires = `(a.${body} ->> 'expiresAt')::timestamptz`;
  const created = `(a.${body} ->> 'createdAt')`;
  const filter = `(p_filter ->> 'status' is null or ${status} = p_filter ->> 'status')
    and (p_filter ->> 'tenant' is null or a.${body} #>> '{subject,principal,tenant}' = p_filter ->> 'tenant')
    and (p_filter ->> 'principalId' is null or a.${body} #>> '{subject,principal,id}' = p_filter ->> 'principalId')
    and (p_filter ->> 'actorId' is null or a.${body} #>> '{subject,actor,id}' = p_filter ->> 'actorId')
    and (p_filter ->> 'session' is null or a.${body} #>> '{subject,session}' = p_filter ->> 'session')`;
  const columns = [
    token,
    body,
    ...mirror.map(([column]) => quoteIdent(column)),
  ];
  const inserted = populate(table, [
    [adopt.token ?? "token", "p_request ->> 'token'"],
    [adopt.body ?? "body", "p_request"],
    ...mirror.map(
      ([column, field]) => [column, MIRRORS[field]("p_request")] as const,
    ),
  ]);
  const insertSql = `-- open a request; a repeated ask keeps the open record and replaces only an expired one
create or replace function ${fn(APPROVAL_STORE.open)}(p_request jsonb)
returns void
language sql
volatile
security definer
set search_path = ''
as $$
  insert into ${table} as a (${columns.join(", ")})
  select ${columns.map((column) => `r.${column}`).join(", ")}
  from ${inserted} r
  on conflict (${token}) do update
    set ${columns
      .filter((column) => column !== token)
      .map((column) => `${column} = excluded.${column}`)
      .join(", ")}
    where ${status} = 'expired' or ${expires} <= now()
$$;`;
  const attachSql = `create or replace function ${fn(APPROVAL_STORE.open)}(p_request jsonb)
returns void
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  update ${table} a
  set ${body} = p_request${mirrorSet(table, mirror, "p_request")}
  where a.${token} = p_request ->> 'token'
    and (a.${body} is null or ${status} = 'expired' or ${expires} <= now());
  if not found and not exists (select 1 from ${table} a where a.${token} = p_request ->> 'token') then
    raise exception using
      errcode = 'P0002',
      hint = 'insert the application row with this token before opening the request',
      message = 'permdock: no row of ${adopt.table.replaceAll("'", "''")} holds approval token ' || (p_request ->> 'token');
  end if;
end;
$$;`;
  return `-- approval store adopted onto ${adopt.table}: ApprovalRequest bodies in ${adopt.body ?? "body"}, keyed by ${adopt.token ?? "token"}; supabaseApprovalStore calls the functions below
alter table ${table} add column if not exists ${token} text;
comment on column ${table}.${token} is '@bsb identifier: the approval token is a SHA-256 digest of the decision inputs, which the approval is bound to, not a secret';
alter table ${table} add column if not exists ${body} jsonb;
create unique index if not exists ${index("token")} on ${table} (${token});
create index if not exists ${index("page")} on ${table} ((${body} ->> 'createdAt') collate "C", ${token} collate "C");
create index if not exists ${index("status")} on ${table} ((${body} ->> 'status'));
${jsonSchema ? bodySchemaSql(table, body, `${base}_permdock_body_schema`) : ""}
${open === "attach" ? attachSql : insertSql}
${serverOnly(fn(APPROVAL_STORE.open), "jsonb")}

create or replace function ${fn(APPROVAL_STORE.get)}(p_token text)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select a.${body} from ${table} a where a.${token} = p_token
$$;
${serverOnly(fn(APPROVAL_STORE.get), "text")}

-- write a verdict over the record it was computed from: still pending, unexpired, with p_seen approvals
create or replace function ${fn(APPROVAL_STORE.resolve)}(p_token text, p_next jsonb, p_seen integer)
returns jsonb
language sql
volatile
security definer
set search_path = ''
as $$
  update ${table} a
  set ${body} = p_next${mirrorSet(table, mirror, "p_next")}
  where a.${token} = p_token
    and ${status} = 'pending'
    and ${expires} > now()
    and coalesce(jsonb_array_length(a.${body} -> 'approvals'), 0) = p_seen
  returning a.${body}
$$;
${serverOnly(fn(APPROVAL_STORE.resolve), "text, jsonb, integer")}

-- consume an approved, unexpired, unconsumed request once
create or replace function ${fn(APPROVAL_STORE.consume)}(p_token text, p_now text)
returns jsonb
language sql
volatile
security definer
set search_path = ''
as $$
  update ${table} a
  set ${body} = a.${body} || jsonb_build_object('consumedAt', p_now)${mirrorSet(table, mirror, `(a.${body} || jsonb_build_object('consumedAt', p_now))`)}
  where a.${token} = p_token
    and ${status} = 'approved'
    and a.${body} ->> 'consumedAt' is null
    and ${expires} > p_now::timestamptz
  returning a.${body}
$$;
${serverOnly(fn(APPROVAL_STORE.consume), "text, text")}

-- one page in (createdAt, token) order after the cursor position
create or replace function ${fn(APPROVAL_STORE.list)}(p_filter jsonb, p_after_created text, p_after_token text, p_limit integer)
returns setof jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select a.${body}
  from ${table} a
  where a.${body} is not null
    and ${filter}
    and (p_after_created is null
      or (${created} collate "C", a.${token} collate "C") > (p_after_created collate "C", p_after_token collate "C"))
  order by ${created} collate "C", a.${token} collate "C"
  limit p_limit
$$;
${serverOnly(fn(APPROVAL_STORE.list), "jsonb, text, text, integer")}

create or replace function ${fn(APPROVAL_STORE.expire)}(p_now text)
returns integer
language sql
volatile
security definer
set search_path = ''
as $$
  with expired as (
    update ${table} a
    set ${body} = a.${body} || '{"status":"expired"}'::jsonb${mirrorSet(table, mirror, `(a.${body} || '{"status":"expired"}'::jsonb)`)}
    where ${status} = 'pending' and ${expires} <= p_now::timestamptz
    returning 1
  )
  select count(*)::integer from expired
$$;
${serverOnly(fn(APPROVAL_STORE.expire), "text")}

-- reject every pending request the filter matches, as system:<by>
create or replace function ${fn(APPROVAL_STORE.cancel)}(p_filter jsonb, p_by text, p_note text, p_now text)
returns integer
language sql
volatile
security definer
set search_path = ''
as $$
  with cancelled as (
    update ${table} a
    set ${body} = (a.${body} - 'note') || jsonb_strip_nulls(jsonb_build_object(
        'status', 'rejected', 'resolvedAt', p_now, 'resolvedBy', 'system:' || p_by, 'note', p_note
      ))${mirrorSet(
        table,
        mirror,
        `((a.${body} - 'note') || jsonb_strip_nulls(jsonb_build_object('status', 'rejected', 'resolvedAt', p_now, 'resolvedBy', 'system:' || p_by, 'note', p_note)))`,
      )}
    where ${status} = 'pending'
      and ${filter.replaceAll("\n    ", "\n      ")}
    returning 1
  )
  select count(*)::integer from cancelled
$$;
${serverOnly(fn(APPROVAL_STORE.cancel), "jsonb, text, text, text")}
`;
}
