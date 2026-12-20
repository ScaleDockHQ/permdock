import type { RlsMembershipTable } from "../types.ts";
import type { RlsSqlContext } from "./context.ts";

import { byCodePoint } from "../../core/compare.ts";
import { configError } from "../core/errors.ts";
import { tenantTypeOf } from "./columns.ts";
import { CLAIM } from "./context.ts";
import { qualified, quoteIdent, quoteLiteral } from "./quote.ts";

/**
 * A role with `for` counts only on a membership of one of those kinds: `case
 * role when 'admin' then via = any(...) ... else true end`. A missing kind
 * (`viaExpr` null) holds none of them. A constant kind folds into the roles it
 * excludes, or no filter. `undefined` when nothing is filtered.
 *
 * With `rls.contacts` and the SQL of the grant's permission key (`grantSql`), a
 * role without `for` (the `else` arm) also drops a write key on a membership of
 * the contact kind, as a contact principal does in process.
 */
export function kindFilterSql(
  ctx: RlsSqlContext,
  roleExpr: string,
  viaExpr: MemberVia,
  grantSql?: string,
): string | undefined {
  const kinds = Object.entries(ctx.ownership?.kinds ?? {}).toSorted(
    ([a], [b]) => byCodePoint(a, b),
  );
  const fallback = bothSql(
    contactArmSql(ctx, viaExpr, grantSql),
    openKindSql(ctx, viaExpr),
  );
  if (kinds.length === 0) {
    return fallback === "true" ? undefined : fallback;
  }
  if (typeof viaExpr !== "string") {
    if (fallback !== "true") {
      const arms = kinds.map(
        ([role, allowed]) =>
          `when ${quoteLiteral(role)} then ${viaAllowed(viaExpr.value, allowed)}`,
      );
      return `case ${roleExpr} ${arms.join(" ")} else ${fallback} end`;
    }
    const excluded = kinds
      .filter(([, allowed]) => !viaAllowed(viaExpr.value, allowed))
      .map(([role]) => role);
    return excluded.length === 0
      ? undefined
      : `not (${roleExpr} = any(array[${excluded.map(quoteLiteral).join(", ")}]::text[]))`;
  }
  const arms = kinds.map(
    ([role, allowed]) =>
      `when ${quoteLiteral(role)} then coalesce(${viaExpr}, '') = any(array[${allowed.map(quoteLiteral).join(", ")}]::text[])`,
  );
  return `case ${roleExpr} ${arms.join(" ")} else ${fallback} end`;
}

/**
 * What a role without `for` allows on a membership: `true`, or with
 * `rls.contacts` and a grant, no write key on a contact membership.
 */
function contactArmSql(
  ctx: RlsSqlContext,
  viaExpr: MemberVia,
  grantSql: string | undefined,
): string {
  const contacts = ctx.contacts;
  if (contacts === undefined || grantSql === undefined) {
    return "true";
  }
  const writes = `${grantSql} = any(array[${contacts.writeKeys.map(quoteLiteral).join(", ")}]::text[])`;
  if (typeof viaExpr !== "string") {
    return viaExpr.value === contacts.via ? `not (${writes})` : "true";
  }
  return `not (coalesce(${viaExpr}, '') = ${quoteLiteral(contacts.via)} and ${writes})`;
}

/**
 * The filter that keeps custom roles off a contact or an advisor membership: a
 * custom role has no `for`, and in process neither kind uses a grant from one.
 * `undefined` when no such kind applies to the membership.
 */
export function contactCustomSql(
  ctx: RlsSqlContext,
  viaExpr: MemberVia,
): string | undefined {
  const contacts = ctx.contacts;
  const open = openKindSql(ctx, viaExpr);
  if (contacts === undefined) {
    return open === "true" ? undefined : open;
  }
  const notContact =
    typeof viaExpr === "string"
      ? `coalesce(${viaExpr}, '') <> ${quoteLiteral(contacts.via)}`
      : viaExpr.value === contacts.via
        ? "false"
        : "true";
  const both = bothSql(notContact, open);
  return both === "true" ? undefined : both;
}

/**
 * Whether a membership is of no advisor kind (`rls` `ownership.closed`): a role
 * that is not an advisor role of that kind, and every custom role, counts only
 * then. `true` when the policy declares no advisor access.
 */
function openKindSql(ctx: RlsSqlContext, viaExpr: MemberVia): string {
  const closed = ctx.ownership?.closed ?? [];
  if (closed.length === 0) {
    return "true";
  }
  if (typeof viaExpr !== "string") {
    return closed.includes(viaExpr.value ?? "") ? "false" : "true";
  }
  return `coalesce(${viaExpr}, '') <> all(array[${closed.map(quoteLiteral).join(", ")}]::text[])`;
}

/**
 * An advisor membership holds nothing without an expiry: `hasExpiry` is the SQL
 * that is true when the row carries one. `undefined` when the policy declares
 * no advisor access or the kind is a constant outside it.
 */
function advisorExpirySql(
  ctx: RlsSqlContext,
  viaExpr: MemberVia,
  hasExpiry: string | undefined,
): string | undefined {
  const open = openKindSql(ctx, viaExpr);
  if (open === "true") {
    return undefined;
  }
  if (hasExpiry === undefined) {
    return open;
  }
  return open === "false" ? hasExpiry : `(${hasExpiry} or ${open})`;
}

/** The advisor expiry rule on a membership table row, as filter lines. */
export function advisorExpiryLines(
  ctx: RlsSqlContext,
  viaExpr: MemberVia,
  expiresColumn: string | undefined,
  indent: string,
): string[] {
  const sql = advisorExpirySql(
    ctx,
    viaExpr,
    expiresColumn === undefined
      ? undefined
      : `m.${quoteIdent(expiresColumn)} is not null`,
  );
  return sql === undefined ? [] : [`${indent}and ${sql}`];
}

/** The advisor expiry rule on a membership claim `m`, as filter lines. */
export function advisorClaimExpiryLines(
  ctx: RlsSqlContext,
  indent: string,
): string[] {
  const sql = advisorExpirySql(
    ctx,
    "m ->> 'via'",
    "jsonb_typeof(m -> 'expires_at') = 'number'",
  );
  return sql === undefined ? [] : [`${indent}and ${sql}`];
}

/**
 * Several membership sources project no expiry, so an advisor membership read
 * through them could never prove it ends: refuse instead of granting.
 */
export function assertAdvisorSources(ctx: RlsSqlContext): void {
  if ((ctx.ownership?.closed ?? []).length > 0) {
    throw configError(
      "PermDock CLI: advisorAccess needs one membership table or the memberships claim; rls.memberships.sources does not carry the expiry an advisor membership needs",
    );
  }
}

/** Two filters joined with `and`, folding the constants `true` and `false`. */
function bothSql(a: string, b: string): string {
  if (a === "false" || b === "false") {
    return "false";
  }
  if (a === "true") {
    return b;
  }
  return b === "true" ? a : `(${a}) and (${b})`;
}

/**
 * The kind check for one known role; `undefined` when it has no `for` or a
 * constant kind it allows.
 */
export function roleKindSql(
  ctx: RlsSqlContext,
  role: string,
  viaExpr: MemberVia,
  grantSql?: string,
): string | undefined {
  const allowed = ctx.ownership?.kinds[role];
  if (allowed === undefined) {
    const fallback = bothSql(
      contactArmSql(ctx, viaExpr, grantSql),
      openKindSql(ctx, viaExpr),
    );
    return fallback === "true" ? undefined : fallback;
  }
  if (typeof viaExpr !== "string") {
    return viaAllowed(viaExpr.value, allowed) ? undefined : "false";
  }
  return `coalesce(${viaExpr}, '') = any(array[${allowed.map(quoteLiteral).join(", ")}]::text[])`;
}

/** Roles with `for` held globally (no membership, so no kind) grant nothing. */
export function globalKindFilterSql(
  ctx: RlsSqlContext,
  roleExpr: string,
): string | undefined {
  const roles = Object.keys(ctx.ownership?.kinds ?? {}).toSorted();
  return roles.length === 0
    ? undefined
    : `not (${roleExpr} = any(array[${roles.map(quoteLiteral).join(", ")}]::text[]))`;
}

export function keyTenantSql(
  ctx: RlsSqlContext,
  tenant: string | undefined,
): string | undefined {
  const keys = ctx.apiKeys;
  if (keys === undefined) {
    return undefined;
  }
  const named = `nullif(${subjectClaimJsonSql(ctx, keys.claim)} ->> ${quoteLiteral(keys.tenant)}, '')`;
  return tenant === undefined
    ? `${named} is null`
    : `(${named} is null or (${tenant})::text = ${named})`;
}

/**
 * The active-tenant claim cast to the tenant column's type, so the comparison
 * uses the column's index.
 */
export function tenantClaimSql(ctx: RlsSqlContext): string {
  return `${subjectClaimSql(ctx, ctx.tenantClaim)}::${tenantTypeOf(ctx)}`;
}

export const USER_ID_HELPER = "permdock_user_id";

export function userIdHelperSql(ctx: Pick<RlsSqlContext, "schema">): string {
  return qualified(ctx, USER_ID_HELPER);
}

export const SESSION_LIVE_HELPER = "permdock_session_live";

/**
 * `{ subject: { session: { live: true } } }` in a policy; only Supabase has
 * `auth.sessions`.
 */
export function liveSessionSql(ctx: RlsSqlContext): string {
  if (ctx.dialect !== "supabase") {
    throw configError(
      `PermDock CLI: { subject: { session: { live: true } } } reads auth.sessions, which only the supabase dialect has (got ${ctx.dialect})`,
    );
  }
  return `(select ${qualified(ctx, SESSION_LIVE_HELPER)}())`;
}

/**
 * `permdock_session_live()`: the token's `session_id` names a session of its
 * user that is still in `auth.sessions`, so a signed-out or revoked session
 * stops passing before the token's `exp`. A token without one, such as a
 * service key's, is never live.
 */
export function sessionLiveHelperSql(ctx: RlsSqlContext): string {
  const name = qualified(ctx, SESSION_LIVE_HELPER);
  return `create or replace function ${name}()
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_session uuid;
begin
  begin
    v_session := nullif((select auth.jwt()) ->> 'session_id', '')::uuid;
  exception when invalid_text_representation then
    return false;
  end;
  if v_session is null then
    return false;
  end if;
  return exists (
    select 1
    from auth.sessions s
    where s.id = v_session
      and s.user_id::text = ${subjectIdSql(ctx)}::text
      and (s.not_after is null or s.not_after > now())
  );
end;
$$;
revoke execute on function ${name}() from public, anon;
grant execute on function ${name}() to authenticated;
`;
}

export const ASSURANCE_HELPER = "permdock_assurance_met";

/** A `text[]` literal, or `null::text[]` for an empty or missing list. */
export function textArraySql(values: readonly string[] | undefined): string {
  return values === undefined || values.length === 0
    ? "null::text[]"
    : `array[${values.map((value) => quoteLiteral(value)).join(", ")}]::text[]`;
}

/**
 * An `assurance()` grantee as a call to `permdock_assurance_met()`. Only
 * Supabase tokens carry `aal` and `amr` in `auth.jwt()`.
 */
export function assuranceSql(
  ctx: RlsSqlContext,
  grantee: {
    readonly acr?: readonly string[];
    readonly amr?: readonly string[];
    readonly maxAge?: number;
  },
  permission: string,
): string {
  if (ctx.dialect !== "supabase") {
    throw configError(
      `PermDock CLI: grant ${permission} is limited to an assurance grantee, which RLS compiles only in the supabase dialect (got ${ctx.dialect}); enforce it in the application`,
    );
  }
  const maxAge =
    grantee.maxAge === undefined
      ? "null::integer"
      : `${Math.floor(grantee.maxAge)}`;
  return `(select ${qualified(ctx, ASSURANCE_HELPER)}(${textArraySql(grantee.acr)}, ${textArraySql(grantee.amr)}, ${maxAge}))`;
}

/**
 * `permdock_assurance_met(acr, amr, max_age)`: the token meets an `assurance()`
 * grantee, read the way `subjectFromSupabase` reads it. `acr` is `aal` and
 * passes when it is one of `acr`; `amr` holds each `amr[].method` (and plain
 * string entries), plus `mfa` at `aal2`, and must contain every listed method;
 * `max_age` is compared with the latest `amr[].timestamp`. A null or empty
 * list, or a null `max_age`, is no requirement.
 */
export function assuranceHelperSql(ctx: RlsSqlContext): string {
  const name = qualified(ctx, ASSURANCE_HELPER);
  return `create or replace function ${name}(
  p_acr text[],
  p_amr text[],
  p_max_age integer
)
returns boolean
language sql
stable
set search_path = ''
as $$
  with token as (
    select (select auth.jwt()) as claims
  ),
  entries as (
    select
      case jsonb_typeof(e.value)
        when 'string' then e.value #>> '{}'
        when 'object' then e.value ->> 'method'
      end as method,
      case
        when jsonb_typeof(e.value) = 'object'
          and jsonb_typeof(e.value -> 'timestamp') = 'number'
        then (e.value ->> 'timestamp')::numeric
      end as stamped_at
    from token t
    cross join lateral jsonb_array_elements(
      case jsonb_typeof(t.claims -> 'amr')
        when 'array' then t.claims -> 'amr'
        else '[]'::jsonb
      end
    ) as e(value)
  ),
  held as (
    select
      coalesce(array_agg(method) filter (where method is not null and method <> ''), '{}'::text[])
        || case when (select claims ->> 'aal' from token) = 'aal2' then array['mfa'] else '{}'::text[] end
        as methods,
      max(stamped_at) as auth_time
    from entries
  )
  select coalesce(
    (coalesce(cardinality(p_acr), 0) = 0 or (select claims ->> 'aal' from token) = any (p_acr))
    and (coalesce(cardinality(p_amr), 0) = 0 or h.methods @> p_amr)
    and (
      p_max_age is null
      or (h.auth_time is not null and extract(epoch from now()) - h.auth_time <= p_max_age)
    ),
    false
  )
  from held h
$$;
revoke execute on function ${name}(text[], text[], integer) from public, anon;
grant execute on function ${name}(text[], text[], integer) to authenticated;
`;
}

export function subjectIdSql(ctx: RlsSqlContext): string {
  if (ctx.subjectId !== undefined) {
    return ctx.subjectId;
  }
  switch (ctx.dialect) {
    case "supabase":
      return `(select ${userIdHelperSql(ctx)}())`;
    case "neon":
      return "(select auth.user_id())";
    case "guc":
      return `(select current_setting(${quoteLiteral(`${ctx.gucPrefix}.user_id`)}, true))`;
    default: {
      const exhaustive: never = ctx.dialect;
      return exhaustive;
    }
  }
}

export function subjectClaimSql(ctx: RlsSqlContext, claim: string): string {
  if (!CLAIM.test(claim)) {
    throw configError(`PermDock CLI: unsafe claim name '${claim}'`);
  }
  switch (ctx.dialect) {
    case "supabase":
      return `((select auth.jwt()) ->> ${quoteLiteral(claim)})`;
    case "neon":
      return `((select auth.session()) ->> ${quoteLiteral(claim)})`;
    case "guc":
      return `(select current_setting(${quoteLiteral(`${ctx.gucPrefix}.${claim}`)}, true))`;
    default: {
      const exhaustive: never = ctx.dialect;
      return exhaustive;
    }
  }
}

/** A claim as `jsonb`; the `guc` dialect stores JSON text in `<prefix>.<claim>`. */
export function subjectClaimJsonSql(ctx: RlsSqlContext, claim: string): string {
  if (!CLAIM.test(claim)) {
    throw configError(`PermDock CLI: unsafe claim name '${claim}'`);
  }
  switch (ctx.dialect) {
    case "supabase":
      return `((select auth.jwt()) -> ${quoteLiteral(claim)})`;
    case "neon":
      return `((select auth.session()) -> ${quoteLiteral(claim)})`;
    case "guc":
      return `nullif((select current_setting(${quoteLiteral(`${ctx.gucPrefix}.${claim}`)}, true)), '')::jsonb`;
    default: {
      const exhaustive: never = ctx.dialect;
      return exhaustive;
    }
  }
}

/**
 * The membership kind of a row: SQL for a column (or a claim entry), or the
 * value every row of the table has, `null` when the table has no kind.
 */
export type MemberVia = string | { readonly value: string | null };

function viaAllowed(value: string | null, allowed: readonly string[]): boolean {
  return allowed.includes(value ?? "");
}

/**
 * The membership kind of a row `m` of `table`: its column as text, or its
 * constant (`null` without one).
 */
export function memberVia(table: RlsMembershipTable): MemberVia {
  const via = table.via;
  if (via === undefined) {
    return { value: null };
  }
  return typeof via === "string"
    ? `m.${quoteIdent(via)}::text`
    : { value: via.value };
}

/**
 * `rls.liveSessions`: one restrictive policy `<name>_live_session` on a table
 * PermDock creates for `authenticated`, or an empty string when it is off.
 */
export function liveSessionPolicySql(
  ctx: RlsSqlContext,
  table: string,
  name: string,
): string {
  if (ctx.liveSessions === undefined) {
    return "";
  }
  const check =
    ctx.liveSessions === "better-supabase"
      ? "(select better_supabase.session_active())"
      : liveSessionSql(ctx);
  const policy = quoteIdent(`${name}_live_session`);
  return `
drop policy if exists ${policy} on ${table};
create policy ${policy} on ${table}
  as restrictive for all to authenticated
  using (${check})
  with check (${check});`;
}
