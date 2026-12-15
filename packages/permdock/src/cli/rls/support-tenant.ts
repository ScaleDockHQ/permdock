import type { RlsSqlContext } from "../sql/context.ts";

import { findScope } from "../../core/scopes.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteTable,
} from "../sql/quote.ts";
import { subjectClaimJsonSql } from "../sql/subject.ts";
import { tenantAuthenticationSql } from "./tenant-authentication.ts";

export const SUPPORT_HELPERS = {
  live: "permdock_support_live",
  tenant: "permdock_support_tenant",
  kind: "permdock_support_kind",
  allows: "permdock_support_allows",
} as const;

/**
 * Whether the generated SQL includes support-session helpers and narrowing:
 * true whenever a managing scope, scope support rule, `rls.manages` or
 * `rls.supportSessions` is configured. Off otherwise so projects without them
 * get no SQL diff.
 */
export function hasSupportSessions(ctx: RlsSqlContext): boolean {
  return (
    ctx.supportSessions !== undefined ||
    (ctx.manages !== undefined && ctx.manages.length > 0) ||
    ctx.supportForbids !== undefined ||
    ctx.scopes.some(
      (scope) => scope.manages !== undefined || scope.support !== undefined,
    )
  );
}

/**
 * SQL boolean expression that is false when a support session has ended or
 * expired.
 */
export function supportLiveExpr(ctx: RlsSqlContext): string | undefined {
  if (ctx.namedUser === true || !hasSupportSessions(ctx)) {
    return undefined;
  }
  if (
    ctx.supportSessions?.mode === "better-supabase" ||
    ctx.supportSessions?.mode === "table"
  ) {
    return `(select ${qualified(ctx, SUPPORT_HELPERS.live)}())`;
  }
  return undefined;
}

export function supportTenantCall(ctx: RlsSqlContext): string {
  return `(select ${qualified(ctx, SUPPORT_HELPERS.tenant)}())`;
}

function supportKindCall(ctx: RlsSqlContext): string {
  return `(select ${qualified(ctx, SUPPORT_HELPERS.kind)}())`;
}

export function supportAllowsCall(ctx: RlsSqlContext, grant: string): string {
  return `${qualified(ctx, SUPPORT_HELPERS.allows)}(${grant})`;
}

/**
 * Condition gating global grants and managing-scope helpers: a support token
 * bound to a tenant (or whose session has ended) never holds global or
 * managing-scope grants.
 */
export function supportGlobalOpenSql(ctx: RlsSqlContext): string | undefined {
  if (ctx.namedUser === true || !hasSupportSessions(ctx)) {
    return undefined;
  }
  const live = supportLiveExpr(ctx);
  const noTenant = `${supportTenantCall(ctx)} is null`;
  return live === undefined ? `(${noTenant})` : `(${live} and ${noTenant})`;
}

/**
 * Narrowing predicate for one scope's memberships or rows:
 *
 * - managing scopes require `supportGlobalOpenSql` (never reachable during a
 *   tenant-bound or ended support session);
 * - scopes under the root require a live support session and, when
 *   `permdock_support_tenant()` is non-null, a matching root id.
 */
export function supportNarrowSql(
  ctx: RlsSqlContext,
  scope: string,
  tenantSql: string | undefined,
): string | undefined {
  const support = supportOnlyNarrowSql(ctx, scope, tenantSql);
  const authentication = tenantAuthenticationSql(ctx, tenantSql);
  if (authentication === undefined) {
    return support;
  }
  return support === undefined
    ? authentication
    : `(${support} and ${authentication})`;
}

function supportOnlyNarrowSql(
  ctx: RlsSqlContext,
  scope: string,
  tenantSql: string | undefined,
): string | undefined {
  if (ctx.namedUser === true || !hasSupportSessions(ctx)) {
    return undefined;
  }
  if (findScope(ctx.scopes, scope)?.manages !== undefined) {
    return supportGlobalOpenSql(ctx);
  }
  const live = supportLiveExpr(ctx);
  if (tenantSql === undefined) {
    return live;
  }
  const match = `(${supportTenantCall(ctx)} is null or (${tenantSql})::text = ${supportTenantCall(ctx)})`;
  return live === undefined ? match : `(${live} and ${match})`;
}

/** Memo key suffix for support session tenant, kind and liveness. */
export function supportMemoSuffix(ctx: RlsSqlContext): string {
  if (ctx.namedUser === true || !hasSupportSessions(ctx)) {
    return "";
  }
  const live = supportLiveExpr(ctx);
  const dead =
    live === undefined ? "" : ` || case when ${live} then '' else '|dead' end`;
  return ` || '|st:' || coalesce(${supportTenantCall(ctx)}, '') || '|sk:' || coalesce(${supportKindCall(ctx)}, '')${dead}`;
}

function executeGrants(fn: string, args: string, anonExecute: boolean): string {
  return anonExecute
    ? `revoke execute on function ${fn}(${args}) from public;\ngrant execute on function ${fn}(${args}) to anon, authenticated;`
    : `revoke execute on function ${fn}(${args}) from public, anon;\ngrant execute on function ${fn}(${args}) to authenticated;`;
}

function forbidsJson(ctx: RlsSqlContext): string {
  return quoteLiteral(JSON.stringify(ctx.supportForbids ?? {}));
}

function liveTableFunctionSql(
  ctx: RlsSqlContext,
  source: Extract<
    NonNullable<RlsSqlContext["supportSessions"]>,
    { mode: "table" }
  >,
  anonExecute: boolean,
): string {
  const fn = qualified(ctx, SUPPORT_HELPERS.live);
  const act = subjectClaimJsonSql(ctx, "act");
  return `-- true unless a support session token names an ended, expired or unknown session row
create or replace function ${fn}()
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_act jsonb := ${act};
  v_claimed text;
begin
  if v_act is null or v_act = 'null'::jsonb then
    return true;
  end if;
  if coalesce(v_act ->> 'kind', '') <> 'support' then
    return true;
  end if;
  v_claimed := v_act ->> 'session_id';
  if v_claimed is null or v_claimed = '' then
    return false;
  end if;
  return coalesce((
    select s.${quoteIdent(source.endedAt)} is null and s.${quoteIdent(source.expiresAt)} > now()
    from ${quoteTable(source.table)} s
    where s.${quoteIdent(source.id)}::text = v_claimed
  ), false);
end;
$$;
${executeGrants(fn, "", anonExecute)}`;
}

/**
 * Emits `permdock_support_tenant()`, `permdock_support_kind()`,
 * `permdock_support_allows(p_grant)` and, in `{ table }` mode,
 * `permdock_support_live()`.
 */
export function supportHelpersSql(
  ctx: RlsSqlContext,
  anonExecute: boolean,
): string {
  if (!hasSupportSessions(ctx)) {
    return "";
  }
  const tenantFn = qualified(ctx, SUPPORT_HELPERS.tenant);
  const kindFn = qualified(ctx, SUPPORT_HELPERS.kind);
  const allowsFn = qualified(ctx, SUPPORT_HELPERS.allows);
  const act = subjectClaimJsonSql(ctx, "act");
  const perm = `split_part(split_part(p_grant, '#', 1), '@', 1)`;
  const forbids = forbidsJson(ctx);
  const mode = ctx.supportSessions;

  if (mode?.mode === "better-supabase") {
    const liveFn = qualified(ctx, SUPPORT_HELPERS.live);
    // plpgsql resolves better_supabase.* at call time so rls.sql can be applied
    // before the better-supabase blocks that call permdock.* helpers.
    return [
      `-- true unless a support session token names an ended, expired or unknown session row
create or replace function ${liveFn}()
returns boolean
language plpgsql
stable
security invoker
set search_path = ''
as $$
begin
  return (select better_supabase.support_session_live());
end;
$$;
${executeGrants(liveFn, "", anonExecute)}`,
      `-- active support session's bound tenant id, from better-supabase liveness
create or replace function ${tenantFn}()
returns text
language plpgsql
stable
security invoker
set search_path = ''
as $$
begin
  return (select better_supabase.support_tenant_id());
end;
$$;
${executeGrants(tenantFn, "", anonExecute)}`,
      `-- active support session's kind, from better-supabase liveness
create or replace function ${kindFn}()
returns text
language plpgsql
stable
security invoker
set search_path = ''
as $$
begin
  return (select better_supabase.support_session_kind());
end;
$$;
${executeGrants(kindFn, "", anonExecute)}`,
      `-- whether the current support session is live and allows p_grant
create or replace function ${allowsFn}(p_grant text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_perm text := ${perm};
  v_kind text;
begin
  if not (select better_supabase.support_session_live()) then
    return false;
  end if;
  if not (select better_supabase.support_kind_allows_permission(v_perm)) then
    return false;
  end if;
  v_kind := coalesce(
    (select better_supabase.support_session_kind()),
    case when (${act}) ->> 'kind' = 'support' then 'support' else '' end
  );
  return not coalesce((${forbids}::jsonb -> v_kind) ? v_perm, false);
end;
$$;
${executeGrants(allowsFn, "text", anonExecute)}`,
    ].join("\n\n");
  }

  if (mode?.mode === "table") {
    const liveCall = `(select ${qualified(ctx, SUPPORT_HELPERS.live)}())`;
    return [
      liveTableFunctionSql(ctx, mode, anonExecute),
      `-- active support session's bound tenant id, checked against ${mode.table}
create or replace function ${tenantFn}()
returns text
language sql
stable
security invoker
set search_path = ''
as $$
  select case
    when (${act}) ->> 'kind' = 'support' and ${liveCall}
    then nullif((${act}) ->> 'tenant_id', '')
    else null
  end
$$;
${executeGrants(tenantFn, "", anonExecute)}`,
      `-- active support session's kind, checked against ${mode.table}
create or replace function ${kindFn}()
returns text
language sql
stable
security invoker
set search_path = ''
as $$
  select case
    when (${act}) ->> 'kind' = 'support' and ${liveCall}
    then nullif((${act}) ->> 'session_kind', '')
    else null
  end
$$;
${executeGrants(kindFn, "", anonExecute)}`,
      `-- whether the current support session is live and allows p_grant
create or replace function ${allowsFn}(p_grant text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case
    when not ${liveCall} then false
    when coalesce((${act}) ->> 'kind', '') <> 'support' then true
    else not coalesce(
      (${forbids}::jsonb -> coalesce(${supportKindCall(ctx)}, 'support'))
        ? ${perm},
      false
    )
  end
$$;
${executeGrants(allowsFn, "text", anonExecute)}`,
    ].join("\n\n");
  }

  return [
    `-- support session's bound tenant id from the token claim (no liveness source configured)
create or replace function ${tenantFn}()
returns text
language sql
stable
security invoker
set search_path = ''
as $$
  select case
    when (${act}) ->> 'kind' = 'support'
    then nullif((${act}) ->> 'tenant_id', '')
    else null
  end
$$;
${executeGrants(tenantFn, "", anonExecute)}`,
    `-- support session's kind from the token claim (no liveness source configured)
create or replace function ${kindFn}()
returns text
language sql
stable
security invoker
set search_path = ''
as $$
  select case
    when (${act}) ->> 'kind' = 'support'
    then nullif((${act}) ->> 'session_kind', '')
    else null
  end
$$;
${executeGrants(kindFn, "", anonExecute)}`,
    `-- whether the current support session kind allows p_grant
create or replace function ${allowsFn}(p_grant text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case
    when coalesce((${act}) ->> 'kind', '') <> 'support' then true
    else not coalesce(
      (${forbids}::jsonb -> coalesce(${supportKindCall(ctx)}, 'support'))
        ? ${perm},
      false
    )
  end
$$;
${executeGrants(allowsFn, "text", anonExecute)}`,
  ].join("\n\n");
}
