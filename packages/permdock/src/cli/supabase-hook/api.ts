import type { PermDockConfig } from "../types.ts";
import type { Parts } from "./parts.ts";

import {
  AUTHZ_VERSION_TABLE,
  HOOK_API_SCHEMA,
  hookApiNames,
} from "../../supabase/sources.ts";
import { SQL_HELPER_DEFS } from "../../supabase/sql-helpers.ts";
import { configError } from "../core/errors.ts";
import { resolveAuthorize } from "../rls/rbac.ts";
import { activeRowSql } from "../sql/active.ts";
import { firstScopeType, sqlType } from "../sql/columns.ts";
import {
  quoteIdent,
  quoteLiteral,
  quoteQualified,
  quoteTable,
} from "../sql/quote.ts";
import { customRolesOn } from "../sql/shared.ts";
import { USER_ID_HELPER } from "../sql/subject.ts";
import {
  DISABLED_IN_FOR,
  MEMBERSHIPS_FOR,
  SUSPENDED_IN_FOR,
  heldSql,
} from "./entries.ts";
import { typedUsers } from "./memberships.ts";
import { hookTeamReader } from "./teams.ts";

const SUBJECT_FOR = "subject_for";
export const PERMDOCK_SUBJECT: string = SQL_HELPER_DEFS.subject.name;

/**
 * `subject_for(p_user uuid) returns jsonb`: what the hook would put in a token
 * for `p_user`, from the same membership, role, suspension and version reads,
 * plus the custom roles the user holds when `database` mode keeps them in
 * tables. A backend that only has PostgREST (`postgrestSources`) builds a
 * subject for an acting user or a job from it. Naming the user is why no client
 * role may execute it.
 */
export function subjectForSql(parts: Parts, config: PermDockConfig): string {
  return subjectSql(parts, config, false);
}

/**
 * `subject_for(p_user, p_tenant) returns jsonb`: `subject_for(p_user)` for one
 * tenant. The memberships are the entries `memberships_for(p_user, p_tenant)`
 * reads for that tenant alone, so the custom roles and their versions follow
 * the one tenant, and `team_ids` keeps the teams of that tenant (none without a
 * membership there, and none when `supabase.hook.teams` has no `tenant` column
 * to tell them apart). The global roles, the authorization version and the
 * `claims` of `supabase.hook.claims` are the user's, not the tenant's. An
 * unknown tenant, a tenant the user holds no membership in and a null
 * `p_tenant` answer with no memberships: the function never reads another
 * tenant. Same security posture as the one-argument form: `security definer`,
 * empty `search_path`, no client role may execute it.
 */
export function subjectForTenantSql(
  parts: Parts,
  config: PermDockConfig,
): string {
  return subjectSql(parts, config, true);
}

function subjectSql(
  parts: Parts,
  config: PermDockConfig,
  tenant: boolean,
): string {
  const schema = quoteIdent(parts.schema);
  const fn = `${schema}.${SUBJECT_FOR}`;
  const tenantType = tenant ? tenantTypeFor(parts, config) : "";
  const params = tenant ? `p_user uuid, p_tenant ${tenantType}` : "p_user uuid";
  const types = tenant ? `uuid, ${tenantType}` : "uuid";
  const entries = tenant
    ? `${schema}.${MEMBERSHIPS_FOR}(uid, p_tenant::text)`
    : `${schema}.${MEMBERSHIPS_FOR}(uid)`;
  const roles = heldSql(parts, "uid");
  const suspended =
    parts.users === undefined
      ? ""
      : `
  if not ${activeRowSql(parts.users, "uid")} then
    return jsonb_build_object('id', uid::text, 'active', false);
  end if;`;
  const version = parts.version
    ? `
  select v.version into ver from ${schema}.${quoteIdent(AUTHZ_VERSION_TABLE)} v where v.user_id = uid;
  ver := coalesce(ver, 0);`
    : "";
  const teamsConfig = parts.hook.teams;
  const teamTenant =
    teamsConfig !== undefined && tenant && teamsConfig.tenant !== undefined
      ? `
      where team_id in (
        select t.${quoteIdent(teamsConfig.team)} from ${quoteQualified(teamsConfig.table)} t
        where t.${quoteIdent(teamsConfig.tenant)}::text = p_tenant::text
      )`
      : "";
  const teams =
    teamsConfig === undefined || (tenant && teamsConfig.tenant === undefined)
      ? ""
      : `
  select ${tenant ? "case when memberships = '[]'::jsonb then '[]'::jsonb else " : ""}coalesce((
    select jsonb_agg(to_jsonb(u.id::text) order by u.n)
    from unnest(array(
      select team_id from ${quoteIdent(parts.helpers.schema)}.${quoteIdent(hookTeamReader(parts))}(uid, ${tenant ? "p_tenant::text" : "null"}) as team(team_id)${teamTenant}
    )) with ordinality as u(id, n)
  ), '[]'::jsonb)${tenant ? " end" : ""}
    into team_ids;
  if team_ids <> '[]'::jsonb then
    claims := jsonb_set(claims, '{team_ids}', team_ids);
  end if;`;
  const extra = parts.extra
    .map(
      (entry) => `
  extra := ${quoteTable(entry.fn)}(uid);
  if extra is not null then
    claims := jsonb_set(claims, ${quoteLiteral(`{${entry.claim}}`)}, extra);
  end if;`,
    )
    .join("");
  const suspendedIn =
    parts.tenants === undefined
      ? ""
      : tenant
        ? `
  select case when ids ? p_tenant::text then jsonb_build_array(p_tenant::text) else '[]'::jsonb end
    into suspended
    from (select ${schema}.${SUSPENDED_IN_FOR}(uid) as ids) s;`
        : `
  suspended := ${schema}.${SUSPENDED_IN_FOR}(uid);`;
  const disabledIn = parts.disabledIn
    ? tenant
      ? `
  select case when ids ? p_tenant::text then jsonb_build_array(p_tenant::text) else '[]'::jsonb end
    into disabled_ids
    from (select ${schema}.${DISABLED_IN_FOR}(uid) as ids) s;`
      : `
  disabled_ids := ${schema}.${DISABLED_IN_FOR}(uid);`
    : "";
  const custom =
    customRolesOn(config.rls) && resolveAuthorize(config) === "database"
      ? customRolesOfSql(
          parts,
          sqlType(firstScopeType(config.rls?.scopeTypes, parts.scopes)),
        )
      : "";
  return `-- the subject the hook would mint for p_user${tenant ? ", with the memberships of p_tenant only" : ""}, for a backend acting for a stored user; no client role may execute it
create or replace function ${fn}(${params})
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  uid uuid := p_user;
  held jsonb;
  memberships jsonb;
  custom jsonb := '[]'::jsonb;${custom === "" ? "" : "\n  custom_versions jsonb := '{}'::jsonb;"}
  ver bigint;${parts.tenants === undefined ? "" : "\n  suspended jsonb := '[]'::jsonb;"}${parts.disabledIn ? "\n  disabled_ids jsonb := '[]'::jsonb;" : ""}
  claims jsonb := '{}'::jsonb;${teamsConfig === undefined ? "" : "\n  team_ids jsonb := '[]'::jsonb;"}${parts.extra.length === 0 ? "" : "\n  extra jsonb;"}${typedUsers(parts)}
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;${suspended}
${roles}
  select coalesce(jsonb_agg(x.entry order by x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text), '[]'::jsonb)
    into memberships
    from ${entries} x;${suspendedIn}${disabledIn}${custom}${version}${teams}${extra}
  return jsonb_strip_nulls(jsonb_build_object(
    'claims', case when claims = '{}'::jsonb then null else claims end,
    'id', uid::text,
    'active', true,
    'roles', held,
    'memberships', memberships,${parts.tenants === undefined ? "" : "\n    'suspendedIn', case when suspended = '[]'::jsonb then null else suspended end,"}${parts.disabledIn ? "\n    'disabledIn', case when disabled_ids = '[]'::jsonb then null else disabled_ids end," : ""}
    'customRoles', custom,${custom === "" ? "" : "\n    'customRolesVersions', case when custom_versions = '{}'::jsonb then null else custom_versions end,"}
    'authzVersion', ver
  ));
end;
$$;
revoke execute on function ${fn}(${types}) from public, anon, authenticated;`;
}

/**
 * `<helpers schema>.permdock_subject() returns jsonb`: `subject_for` for the
 * signed-in user, `null` for an anonymous or suspended one. A client role may
 * execute it because it names no user: `bootstrap` calls it so one round trip
 * returns the subject the authorizer would otherwise read again.
 */
export function permdockSubjectSql(parts: Parts): string {
  const helpers = quoteIdent(parts.helpers.schema);
  const fn = `${helpers}.${PERMDOCK_SUBJECT}`;
  return `-- the signed-in user's subject_for record, for a bootstrap that seeds the authorizer; null when anonymous or suspended
create or replace function ${fn}()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  subject jsonb := ${quoteIdent(parts.schema)}.${SUBJECT_FOR}((select ${helpers}.${USER_ID_HELPER}()));
begin
  if subject is null or (subject ->> 'active') is distinct from 'true' then
    return null;
  end if;
  return subject;
end;
$$;
revoke execute on function ${fn}() from public, anon, authenticated;
grant execute on function ${fn}() to authenticated;

${permdockSubjectForTenantSql(parts)}`;
}

/**
 * `<helpers schema>.permdock_subject(p_tenant text) returns jsonb`:
 * `subject_for(p_user, p_tenant)` for the signed-in user, better-supabase's
 * `subjectForTenant`. `null` for an anonymous or suspended caller, a null
 * tenant, a tenant id that is not of the root scope's type, and a tenant the
 * caller holds no membership in, so a page never sees another tenant's
 * memberships. The record carries `tenant`, so a subject cache keeps it apart
 * from the all-tenants record at the same version.
 */
function permdockSubjectForTenantSql(parts: Parts): string {
  const helpers = quoteIdent(parts.helpers.schema);
  const fn = `${helpers}.${PERMDOCK_SUBJECT}`;
  return `-- the signed-in user's subject_for record for one tenant, better-supabase's subjectForTenant; null for a null, malformed or unknown tenant and for a tenant the caller is no member of
create or replace function ${fn}(p_tenant text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_tenant ${parts.tenantType};
  subject jsonb;
begin
  if p_tenant is null then
    return null;
  end if;
  begin
    v_tenant := p_tenant::${parts.tenantType};
  exception when invalid_text_representation then
    return null;
  end;
  subject := ${quoteIdent(parts.schema)}.${SUBJECT_FOR}((select ${helpers}.${USER_ID_HELPER}()), v_tenant);
  if subject is null
    or (subject ->> 'active') is distinct from 'true'
    or (coalesce(jsonb_array_length(subject -> 'memberships'), 0) = 0${parts.tenants === undefined ? "" : " and subject -> 'suspendedIn' is null"}${parts.disabledIn ? " and subject -> 'disabledIn' is null" : ""}) then
    return null;
  end if;
  return subject || jsonb_build_object('tenant', v_tenant::text);
end;
$$;
revoke execute on function ${fn}(text) from public, anon, authenticated;
grant execute on function ${fn}(text) to authenticated;`;
}

/**
 * The PostgREST wrappers `supabase.hook.api` asks for: one `security invoker`
 * function per reader, in the API schema, executable by `service_role` only.
 * The `security definer` readers stay in the hook schema, which the Data API
 * does not expose; `service_role` gets `usage` on it and `execute` on each
 * reader, so no definer function sits in an exposed schema.
 */
export function apiWrappersSql(parts: Parts, config: PermDockConfig): string {
  const api = parts.hook.api;
  if (api === undefined) {
    return "";
  }
  const target = api.schema ?? HOOK_API_SCHEMA;
  const names = hookApiNames(api.prefix);
  const source = quoteIdent(parts.schema);
  const wrapper = (
    name: string,
    inner: string,
    params: string,
    args: string,
    types: string,
    returns: string,
  ): string => {
    const fn = `${quoteIdent(target)}.${quoteIdent(name)}`;
    if (target === parts.schema && name === inner) {
      throw configError(
        `PermDock CLI: supabase.hook.api would replace ${source}.${inner}: set api.schema or api.prefix`,
      );
    }
    return `create or replace function ${fn}(${params})
returns ${returns}
language sql
stable
security invoker
set search_path = ''
as $$ select ${source}.${inner}(${args}) $$;
revoke execute on function ${fn}(${types}) from public, anon, authenticated;
grant execute on function ${fn}(${types}) to service_role;
grant execute on function ${source}.${inner}(${types}) to service_role;`;
  };
  return `-- supabase.hook.api: security invoker wrappers in ${quoteIdent(target)} for a backend that reaches the hook schema through the Data API; only service_role may execute them, and the security definer readers stay in ${source}
grant usage on schema ${source} to service_role;

${wrapper(names.subjectFor, SUBJECT_FOR, "p_user uuid", "p_user", "uuid", "jsonb")}

${wrapper(names.subjectFor, SUBJECT_FOR, `p_user uuid, p_tenant ${tenantTypeFor(parts, config)}`, "p_user, p_tenant", `uuid, ${tenantTypeFor(parts, config)}`, "jsonb")}

${wrapper(names.membersOf, MEMBERS_OF, "p_scope text, p_id text", "p_scope, p_id", "text, text", "jsonb")}

${wrapper(names.authzVersionFor, AUTHZ_VERSION_FOR, "p_user uuid", "p_user", "uuid", "bigint")}${
    storesCustomRoles(config)
      ? `\n\n${wrapper(names.rolesVersionFor, CUSTOM_ROLES_VERSION_FOR, `p_tenant ${tenantTypeFor(parts, config)}`, "p_tenant", tenantTypeFor(parts, config), "bigint")}\n\n${wrapper(names.versionsFor, AUTHZ_VERSIONS_FOR, `p_user uuid, p_tenant ${tenantTypeFor(parts, config)}`, "p_user, p_tenant", `uuid, ${tenantTypeFor(parts, config)}`, "jsonb")}`
      : ""
  }`;
}

/**
 * Whether the custom roles live in the `permdock` tables, which keep a version
 * per tenant.
 */
function storesCustomRoles(config: PermDockConfig): boolean {
  return customRolesOn(config.rls) && resolveAuthorize(config) === "database";
}

function tenantTypeFor(parts: Parts, config: PermDockConfig): string {
  return sqlType(firstScopeType(config.rls?.scopeTypes, parts.scopes));
}

const CUSTOM_ROLES_VERSION_FOR = "custom_roles_version_for";

/**
 * `custom_roles_version_for(p_tenant) returns bigint`: the custom-role version
 * of one tenant, which every edit of a role in the tenant (or of a shared or
 * platform role) raises. A backend that holds a subject read at one version
 * reads this to know whether the tenant's custom roles moved since. No client
 * role may execute it.
 */
export function customRolesVersionForSql(
  parts: Parts,
  config: PermDockConfig,
): string {
  if (!storesCustomRoles(config)) {
    return "";
  }
  const fn = `${quoteIdent(parts.schema)}.${CUSTOM_ROLES_VERSION_FOR}`;
  const type = tenantTypeFor(parts, config);
  const table = `${quoteIdent(parts.helpers.schema)}.custom_role_version`;
  return `-- the custom-role version of p_tenant: its own counter plus the counter of the shared and platform roles; no client role may execute it
create or replace function ${fn}(p_tenant ${type})
returns bigint
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(sum(v.version), 0)::bigint from ${table} v
  where v.tenant_id = p_tenant or v.tenant_id is null
$$;
revoke execute on function ${fn}(${type}) from public, anon, authenticated;`;
}

const AUTHZ_VERSION_FOR = "authz_version_for";
const AUTHZ_VERSIONS_FOR = "authz_versions_for";

/**
 * `authz_version_for(p_user uuid) returns bigint`: the authorization version
 * `subject_for` reports, without reading roles or memberships, so a
 * `claimsFirst` reread can check a token's freshness on every request and read
 * the full subject only when it is behind. `null` for an unknown or suspended
 * user, and when the version is off.
 */
export function authzVersionForSql(parts: Parts): string {
  const schema = quoteIdent(parts.schema);
  const fn = `${schema}.${AUTHZ_VERSION_FOR}`;
  const suspended =
    parts.users === undefined
      ? ""
      : `
  if not ${activeRowSql(parts.users, "uid")} then
    return null;
  end if;`;
  const version = parts.version
    ? `
  select v.version into ver from ${schema}.${quoteIdent(AUTHZ_VERSION_TABLE)} v where v.user_id = uid;
  ver := coalesce(ver, 0);`
    : "";
  return `-- the authorization version subject_for reports for p_user, for a cheap freshness check; no client role may execute it
create or replace function ${fn}(p_user uuid)
returns bigint
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  uid uuid := p_user;
  ver bigint;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;${suspended}${version}
  return ver;
end;
$$;
revoke execute on function ${fn}(uuid) from public, anon, authenticated;`;
}

/**
 * `authz_versions_for(p_user, p_tenant) returns jsonb`: `{ authz, custom_roles
 * }`, the results of `authz_version_for` and `custom_roles_version_for` in one
 * call, for a request that checks a token holding a custom role against both.
 * No client role may execute it.
 */
export function authzVersionsForSql(
  parts: Parts,
  config: PermDockConfig,
): string {
  if (!storesCustomRoles(config)) {
    return "";
  }
  const schema = quoteIdent(parts.schema);
  const fn = `${schema}.${AUTHZ_VERSIONS_FOR}`;
  const type = tenantTypeFor(parts, config);
  return `-- both versions a token that holds a custom role is checked against, in one call; no client role may execute it
create or replace function ${fn}(p_user uuid, p_tenant ${type})
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'authz', ${schema}.${AUTHZ_VERSION_FOR}(p_user),
    'custom_roles', ${schema}.${CUSTOM_ROLES_VERSION_FOR}(p_tenant)
  )
$$;
revoke execute on function ${fn}(uuid, ${type}) from public, anon, authenticated;`;
}

const REFUSE_STALE_TOKEN = "refuse_stale_token";

/**
 * `refuse_stale_token() returns void`, written with `supabase.hook.staleTokens:
 * 'refuse'`: a PostgREST `db_pre_request` function that refuses, with SQLSTATE
 * `PT401`, a request whose token has a `sub` and an `authz_ver` that is missing
 * or differs from `authz_version_for(sub)`, or a `custom_roles_ver` that
 * differs from `custom_roles_version_for` of the token's tenant. A token
 * without a `sub` (anon, service role) passes, and so does a slim OAuth token,
 * which carries no memberships. `anon` and `authenticated` may execute it:
 * PostgREST calls it as the request's role.
 */
export function refuseStaleTokenSql(
  parts: Parts,
  config: PermDockConfig,
): string {
  if (parts.hook.staleTokens !== "refuse") {
    return "";
  }
  if (!parts.version) {
    throw configError(
      "PermDock CLI: supabase.hook.staleTokens 'refuse' compares the authz_ver claim, which supabase.hook.version: false turns off",
    );
  }
  const schema = quoteIdent(parts.schema);
  const fn = `${schema}.${REFUSE_STALE_TOKEN}`;
  const slim =
    parts.oauth === "slim"
      ? `
  -- a slim OAuth token carries no memberships, roles or authz_ver
  if coalesce(claims ->> 'client_id', '') <> '' then
    return;
  end if;`
      : "";
  const custom = storesCustomRoles(config)
    ? `
  if jsonb_typeof(claims -> 'custom_roles_ver') = 'number'
    and coalesce(claims ->> ${quoteLiteral(parts.tenantClaim)}, '') <> '' then
    begin
      current := ${schema}.${CUSTOM_ROLES_VERSION_FOR}((claims ->> ${quoteLiteral(parts.tenantClaim)})::${tenantTypeFor(parts, config)});
    exception when invalid_text_representation then
      current := null;
    end;
    if current is null or (claims ->> 'custom_roles_ver')::numeric <> current then
      raise exception using
        errcode = 'PT401',
        message = 'permdock: stale token',
        detail = 'custom_roles_ver is behind the tenant''s custom roles',
        hint = 'refresh the session and retry';
    end if;
  end if;`
    : "";
  return `-- supabase.hook.staleTokens: refuse a request whose token is behind the stored versions; set it as PostgREST's db_pre_request:
--   alter role authenticator set pgrst.db_pre_request = '${parts.schema}.${REFUSE_STALE_TOKEN}';
--   notify pgrst, 'reload config';
-- or call it from the pre-request function the project already has
create or replace function ${fn}()
returns void
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  claims jsonb := coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb;
  uid uuid;
  current bigint;
begin
  begin
    uid := nullif(claims ->> 'sub', '')::uuid;
  exception when invalid_text_representation then
    uid := null;
  end;
  if uid is null then
    return;
  end if;${slim}
  if jsonb_typeof(claims -> 'authz_ver') is distinct from 'number' then
    raise exception using
      errcode = 'PT401',
      message = 'permdock: stale token',
      detail = 'the token has no authz_ver claim',
      hint = 'refresh the session and retry';
  end if;
  current := ${schema}.${AUTHZ_VERSION_FOR}(uid);
  if current is null or (claims ->> 'authz_ver')::numeric <> current then
    raise exception using
      errcode = 'PT401',
      message = 'permdock: stale token',
      detail = 'authz_ver is behind the stored authorization version',
      hint = 'refresh the session and retry';
  end if;${custom}
end;
$$;
revoke execute on function ${fn}() from public;
grant usage on schema ${schema} to anon, authenticated;
grant execute on function ${fn}() to anon, authenticated;`;
}

const MEMBERS_OF = "members_of";

export function membersOfSql(parts: Parts): string {
  const fn = `${quoteIdent(parts.schema)}.${MEMBERS_OF}`;
  const keep = parts.sources.some((source) => source.sql.keeps);
  const rows = parts.sources
    .map((source) => source.sql.list(keep).replaceAll(/^/gmu, "      "))
    .join("\n      union all\n");
  return `-- the live memberships of one scope instance, for a backend that lists members over PostgREST; no client role may execute it
create or replace function ${fn}(p_scope text, p_id text)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(jsonb_agg(jsonb_build_object(
      'principal', jsonb_build_object('id', s.user_id),
      'membership', jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats${keep ? ", 'keep', s.keep" : ""}
      ))
    ) order by s.user_id, s.roles::text), '[]'::jsonb)
  from (
${rows}
  ) s
$$;
revoke execute on function ${fn}(text, text) from public, anon, authenticated;`;
}

/**
 * The custom roles `p_user` holds: tenant and shared roles named on a
 * membership of the scope (and instance) they live at, and platform roles among
 * the global roles, each with its grants and includes in `CustomRole` form. One
 * indexed read of `custom_role_compiled` per held role. A shadowed tenant role
 * comes along; `resolveCustomRole`'s callers drop it.
 */
function customRolesOfSql(parts: Parts, tenantType: string): string {
  const helpers = quoteIdent(parts.helpers.schema);
  const compiled = `${helpers}.custom_role_compiled`;
  const root = quoteLiteral(parts.root);
  return `
  select coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
      'name', c.role,
      'shared', case when c.tenant_id is null and c.scope <> 'global' then true end,
      'tenant', c.tenant_id::text,
      'scope', c.scope,
      'id', c.scope_id,
      'grants', c.grants,
      'includes', case when cardinality(c.includes) > 0 then to_jsonb(c.includes) end
    )) order by c.tenant_id::text, c.scope, c.scope_id, c.role), '[]'::jsonb)
    into custom
    from (
      select distinct c.tenant_id, c.scope, c.scope_id, c.role, c.grants, c.includes
      from (
        select m ->> 'scope' as scope, m ->> 'id' as id,
          case when m ->> 'scope' = ${root} then m ->> 'id' else m -> 'within' ->> ${root} end as tenant,
          r.role
        from jsonb_array_elements(memberships) m
        cross join lateral jsonb_array_elements_text(case when jsonb_typeof(m -> 'roles') = 'array' then m -> 'roles' else '[]'::jsonb end) r(role)
      ) h
      cross join lateral (
        select t.tenant_id, t.scope, t.scope_id, t.role, t.grants, t.includes from ${compiled} t
        where t.tenant_id = h.tenant::${tenantType} and t.scope = h.scope and t.role = h.role
          and (t.scope_id is null or t.scope_id = h.id)
        union all
        select t.tenant_id, t.scope, t.scope_id, t.role, t.grants, t.includes from ${compiled} t
        where t.tenant_id is null and t.scope = h.scope and t.role = h.role and t.scope_id is null
      ) c
      union
      select t.tenant_id, t.scope, t.scope_id, t.role, t.grants, t.includes
      from jsonb_array_elements_text(held) r(role)
      join ${compiled} t on t.tenant_id is null and t.scope = 'global' and t.role = r.role and t.scope_id is null
    ) c;
  -- the custom-role version of each tenant where a held role is a custom one, so a cached record is served only at the version it was read at
  select coalesce(jsonb_object_agg(v.tenant, ${quoteIdent(parts.schema)}.${CUSTOM_ROLES_VERSION_FOR}(v.tenant::${tenantType})), '{}'::jsonb)
    into custom_versions
    from (
      select distinct case when m ->> 'scope' = ${root} then m ->> 'id' else m -> 'within' ->> ${root} end as tenant
      from jsonb_array_elements(memberships) m
      where exists (
        select 1 from jsonb_array_elements_text(case when jsonb_typeof(m -> 'roles') = 'array' then m -> 'roles' else '[]'::jsonb end) r(role)
        where r.role in (select k ->> 'name' from jsonb_array_elements(custom) k)
      )
    ) v
    where v.tenant is not null;`;
}
