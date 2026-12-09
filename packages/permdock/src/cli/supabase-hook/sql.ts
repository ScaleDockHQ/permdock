import { basename, join, posix } from "node:path";

import type { Scope } from "../../core/scopes.ts";
import type { PermDockConfig } from "../types.ts";
import type { ExtraClaim } from "./claims.ts";
import type { Parts } from "./parts.ts";

import { managingScopes, resolveScope, rootScope } from "../../core/scopes.ts";
import { qualifySqlTable, sqlTextArray } from "../../core/sql.ts";
import { AUTHZ_TOPIC } from "../../supabase/authz-topic.ts";
import { CUSTOM_ROLES_VERSION_CLAIM } from "../../supabase/budget.ts";
import {
  AUTHZ_VERSION_TABLE,
  PERMDOCK_SCHEMA,
  supabaseMembershipsBudget,
  supabaseTenantClaim,
} from "../../supabase/sources.ts";
import { configError } from "../core/errors.ts";
import { CONTACT_WRITES } from "../rls/contact-writes.ts";
import { authAdminRead, hookUri, resolveAuthorize } from "../rls/rbac.ts";
import { beforeFirst } from "../shared/text.ts";
import { activeRowSql, checkSuspension } from "../sql/active.ts";
import { firstScopeType, sqlType } from "../sql/columns.ts";
import { globalRoleSource } from "../sql/global-roles.ts";
import { isTeamScope, memberForHelper } from "../sql/names.ts";
import {
  quoteIdent,
  quoteLiteral,
  quoteQualified,
  quoteTable,
} from "../sql/quote.ts";
import { customRolesOn } from "../sql/shared.ts";
import { membershipSourcesOf } from "../sql/sources.ts";
import { supabaseConfigFile, supabaseDir } from "../supabase-dir.ts";
import {
  attrsPlan,
  beforePlan,
  beforeSql,
  extraClaimsPlan,
  validateGrantsSql,
  validateSql,
} from "./claims.ts";
import {
  DISABLED_IN_FOR,
  MEMBERSHIPS_FOR,
  SUSPENDED_IN_FOR,
  entriesGrantsSql,
  entryTenantSql,
} from "./entries.ts";
import {
  activeFromSql,
  activeSource,
  checkSources,
  hookMemberships,
  memberForPlan,
  positiveInteger,
  typedUsers,
} from "./memberships.ts";
import { membershipsClaim, oauthMode, refreshReuse } from "./refresh.ts";
import { hookTeamReader } from "./teams.ts";

const MANAGED_TRIGGER = "permdock_protect_managed";

export function schemaSql(parts: Parts): string {
  if (parts.schema === "public") {
    return "";
  }
  const schema = quoteIdent(parts.schema);
  return `create schema if not exists ${schema};\nrevoke all on schema ${schema} from public;`;
}

/**
 * The short form of an id (`core/membership-claim.ts`): a UUID as 22 base64url
 * characters, any other id as `=` and its text.
 */
function shortIdSql(id: string): string {
  return `case when ${id} ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then translate(rtrim(encode(decode(replace(${id}, '-', ''), 'hex'), 'base64'), '='), '+/', '-_') else '=' || ${id} end`;
}

export function hookSql(parts: Parts): string {
  const schema = quoteIdent(parts.schema);
  const fn = `${schema}.custom_access_token_hook`;
  const plan = parts.attrs;
  const tableMembershipSource =
    plan === undefined || plan.columns.length === 0 || plan.table === undefined
      ? ""
      : `
  select jsonb_strip_nulls(jsonb_build_object(${plan.columns
    .map(
      (column) => `${quoteLiteral(column)}, to_jsonb(p.${quoteIdent(column)})`,
    )
    .join(", ")}))
    into attrs
    from ${quoteQualified(plan.table)} p
    where p.${quoteIdent(plan.id)} = v_attrs_user;`;
  const fromMeta =
    plan === undefined || plan.meta.length === 0
      ? ""
      : `
  attrs := coalesce(attrs, '{}'::jsonb) || jsonb_strip_nulls(jsonb_build_object(${plan.meta
    .map(
      (key) =>
        `${quoteLiteral(key)}, claims -> 'app_metadata' -> ${quoteLiteral(key)}`,
    )
    .join(", ")}));`;
  const attrs =
    plan === undefined
      ? ""
      : `${tableMembershipSource}${fromMeta}
  if attrs is not null and attrs <> '{}'::jsonb then
    used := octet_length(attrs::text);
    if used > budget then
      truncated := true;
      used := 0;
    else
      claims := jsonb_set(claims, '{attrs}', attrs);
    end if;
  end if;`;
  const versionTable = `${schema}.${quoteIdent(AUTHZ_VERSION_TABLE)}`;
  const version = parts.version
    ? `
  select v.version into ver from ${versionTable} v where v.user_id = uid;
  claims := jsonb_set(claims, '{authz_ver}', to_jsonb(coalesce(ver, 0)));`
    : "";
  const versionClaim = parts.version
    ? `
  claims := jsonb_set(claims, '{authz_ver}', to_jsonb(ver));`
    : "";
  const customVersion =
    parts.customRoles === undefined
      ? ""
      : `
    claims := jsonb_set(claims, ${quoteLiteral(`{${CUSTOM_ROLES_VERSION_CLAIM}}`)}, to_jsonb(${schema}.custom_roles_version_for(active::${parts.customRoles.tenantType})));`;
  const dropCustom =
    parts.customRoles === undefined
      ? ""
      : ` - ${quoteLiteral(CUSTOM_ROLES_VERSION_CLAIM)}`;
  const dropExtra = parts.extra
    .map((entry) => ` - ${quoteLiteral(entry.claim)}`)
    .join("");
  const extra = parts.extra
    .map(
      (entry) => `
  extra := ${quoteTable(entry.fn)}(uid);
  if extra is not null then
    claims := jsonb_set(claims, ${quoteLiteral(`{${entry.claim}}`)}, extra);
  end if;`,
    )
    .join("");
  const dropSuspendedIn = `${parts.tenants === undefined ? "" : " - 'suspended_in'"}${parts.disabledIn ? " - 'disabled_in'" : ""}`;
  const r = parts.refreshReuse;
  const disabledIn = parts.disabledIn
    ? `
  -- outside the memberships budget: the tenants where every membership row of the user is disabled
${r ? "  if not fast then\n    " : "  "}claims := claims - 'disabled_in';
${r ? "    " : "  "}suspended := ${quoteIdent(parts.schema)}.${DISABLED_IN_FOR}(uid);
${r ? "    " : "  "}if suspended <> '[]'::jsonb then
${r ? "      " : "    "}claims := jsonb_set(claims, '{disabled_in}', suspended);
${r ? "    " : "  "}end if;${r ? "\n  end if;" : ""}`
    : "";
  const suspendedIn =
    parts.tenants === undefined
      ? disabledIn
      : `
  -- outside the memberships budget: the tenants the user is a member of while the tenant is suspended; a token refresh that reuses its claims keeps the claim it holds
${parts.refreshReuse ? "  if not fast then\n    " : "  "}claims := claims - 'suspended_in';
${parts.refreshReuse ? "    " : "  "}suspended := ${quoteIdent(parts.schema)}.${SUSPENDED_IN_FOR}(uid);
${parts.refreshReuse ? "    " : "  "}if suspended <> '[]'::jsonb then
${parts.refreshReuse ? "      " : "    "}claims := jsonb_set(claims, '{suspended_in}', suspended);
${parts.refreshReuse ? "    " : "  "}end if;${parts.refreshReuse ? "\n  end if;" : ""}${disabledIn}`;
  const dropTeams =
    parts.hook.teams === undefined
      ? ""
      : " - 'team_ids' - 'team_ids_truncated'";
  const suspended =
    parts.users === undefined
      ? ""
      : `
  if not ${activeRowSql(parts.users, "uid")} then
    claims := claims - 'memberships_truncated' - 'attrs'${dropTeams}${dropSuspendedIn} - ${quoteLiteral(parts.tenantClaim)}${dropCustom}${dropExtra};
    claims := claims || jsonb_build_object('user_role', '[]'::jsonb, 'roles', '[]'::jsonb, 'memberships', '[]'::jsonb);${version}
    return jsonb_set(event, '{claims}', claims);
  end if;`;
  const teamsConfig = parts.hook.teams;
  const teams =
    teamsConfig === undefined
      ? ""
      : `
  -- the teams share the budget with the roles, the attrs, the version and the memberships already kept
  if used + octet_length(kept::text) + octet_length(team_ids::text) > budget then
    team_truncated := true;
  end if;
  if team_truncated then
    claims := jsonb_set(claims, '{team_ids_truncated}', 'true'::jsonb);
  else
    claims := claims - 'team_ids_truncated';
    if team_ids <> '[]'::jsonb then
      claims := jsonb_set(claims, '{team_ids}', team_ids);
    end if;
  end if;`;
  const schemaName = quoteIdent(parts.schema);
  const rolesCte =
    parts.roles === undefined
      ? "select '[]'::jsonb as held"
      : `select ${schemaName}.global_roles_for(uid) as held`;
  const versionCte = parts.version
    ? `,
    pdk_version as (
      select coalesce((select v.version from ${versionTable} v where v.user_id = uid), 0) as ver
    )`
    : "";
  const teamsCte =
    teamsConfig === undefined
      ? ""
      : `,
    pdk_teams as (
      select coalesce(jsonb_agg(to_jsonb(u.id::text) order by u.n), '[]'::jsonb) as team_ids
      from unnest(array(
        select team_id from ${quoteIdent(parts.helpers.schema)}.${quoteIdent(hookTeamReader(parts))}(uid, active) as team(team_id)
      )) with ordinality as u(id, n)
    )`;
  // user_role repeats the roles (the one role, or the list), and the tenant claim is written whenever a membership is in the active tenant: both count.
  const userRoleBytes =
    "octet_length(case jsonb_array_length(pdk_roles.held) when 0 then '' when 1 then (pdk_roles.held -> 0)::text else pdk_roles.held::text end)";
  const header = parts.membershipsClaim
    ? " + octet_length(pdk_tables.s::text) + octet_length(pdk_tables.r::text) + octet_length(pdk_tables.v::text) + 44"
    : "";
  const fixed = `used + octet_length(pdk_roles.held::text)${header} + ${userRoleBytes} + coalesce(octet_length(to_jsonb(active)::text), 0)${parts.customRoles === undefined ? "" : " + 20"}${parts.version ? " + octet_length(pdk_version.ver::text)" : ""}`;
  const fixedFrom = `pdk_roles${parts.version ? ", pdk_version" : ""}${parts.membershipsClaim ? ", pdk_tables" : ""}`;
  const itemsCte = parts.membershipsClaim
    ? `,
    pdk_plain as (
      select x.ord, x.entry, x.root_id,
        x.entry - 'scope' - 'id' - 'roles' - 'via' = '{}'::jsonb
          and jsonb_typeof(x.entry -> 'scope') = 'string'
          and coalesce(jsonb_typeof(x.entry -> 'via'), 'string') = 'string'
          and jsonb_typeof(x.entry -> 'id') = 'string'
          and jsonb_typeof(x.entry -> 'roles') = 'array'
          and not exists (select 1 from jsonb_array_elements(x.entry -> 'roles') v where jsonb_typeof(v) <> 'string') as plain
      from pdk_entries x
    ),
    pdk_tables as (
      select
        coalesce((select jsonb_agg(t.v order by t.v collate "C") from (select distinct p.entry ->> 'scope' as v from pdk_plain p where p.plain) t), '[]'::jsonb) as s,
        coalesce((select jsonb_agg(t.v order by t.v collate "C") from (select distinct r.v from pdk_plain p cross join lateral jsonb_array_elements_text(p.entry -> 'roles') as r(v) where p.plain) t), '[]'::jsonb) as r,
        coalesce((select jsonb_agg(t.v order by t.v collate "C") from (select distinct p.entry ->> 'via' as v from pdk_plain p where p.plain and p.entry ? 'via') t), '[]'::jsonb) as v
    ),
    pdk_items as (
      select p.ord, p.entry, p.root_id, p.plain,
        case when p.plain then
          jsonb_build_array(
            (select a.n - 1 from jsonb_array_elements_text(t.s) with ordinality as a(v, n) where a.v = p.entry ->> 'scope'),
            ${shortIdSql("(p.entry ->> 'id')")},
            coalesce((select a.n - 1 from jsonb_array_elements_text(t.v) with ordinality as a(v, n) where a.v = p.entry ->> 'via'), -1)
          ) || coalesce((
            select jsonb_agg(b.n - 1 order by q.o)
            from jsonb_array_elements_text(p.entry -> 'roles') with ordinality as q(v, o)
            join jsonb_array_elements_text(t.r) with ordinality as b(v, n) on b.v = q.v
          ), '[]'::jsonb)
        else p.entry end as item
      from pdk_plain p, pdk_tables t
    )`
    : "";
  const managingList = managingScopes(parts.scopes).map((scope) => scope.name);
  const managingOrder =
    managingList.length === 0
      ? ""
      : `, (x.entry ->> 'scope' = any(${sqlTextArray(managingList)})) desc`;
  const ranked = parts.membershipsClaim
    ? `,
    pdk_ranked as (
      select x.entry, x.item, x.plain, x.root_id is not distinct from active as current,
        row_number() over w as n,
        sum(octet_length(x.item::text)) over w as bytes
      from pdk_items x
      window w as (
        order by (x.root_id is not distinct from active) desc${managingOrder}, x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text
        rows between unbounded preceding and current row
      )
    ),
    pdk_kept as (
      select r.* from pdk_ranked r, pdk_fixed f where f.bytes + 2 + r.bytes + 2 * (r.n - 1) <= budget
    )`
    : "";
  const keptSelect = parts.membershipsClaim
    ? `(select case when count(*) = 0 then '[]'::jsonb else jsonb_strip_nulls(jsonb_build_object(
        's', nullif((select t.s from pdk_tables t), '[]'::jsonb), 'r', nullif((select t.r from pdk_tables t), '[]'::jsonb), 'v', nullif((select t.v from pdk_tables t), '[]'::jsonb),
        'e', nullif(coalesce(jsonb_agg(k.item order by k.n) filter (where k.plain), '[]'::jsonb), '[]'::jsonb),
        'o', nullif(coalesce(jsonb_agg(k.item order by k.n) filter (where not k.plain), '[]'::jsonb), '[]'::jsonb)
      )) end from pdk_kept k),
    truncated or (select count(*) from pdk_ranked) > (select count(*) from pdk_kept),
    active is not null and coalesce((select bool_or(k.current) from pdk_ranked k), false),`
    : `'[]'::jsonb,
    truncated or exists (select 1 from pdk_entries),
    active is not null and coalesce((select bool_or(x.root_id is not distinct from active) from pdk_entries x), false),`;
  const readQuery = `  -- one statement reads the roles, the memberships${teamsConfig === undefined ? "" : ", the teams"}${parts.version ? " and the authorization version" : ""}; the budget counts every slice${parts.membershipsClaim ? "" : "\n  -- supabase.hook.membershipsClaim is false: the claim keeps no entry, and memberships_truncated sends a reader to the database"}
  with pdk_roles as (
      ${rolesCte}
    )${versionCte}${teamsCte},
    pdk_entries as (
      select e.ord, e.entry, ${entryTenantSql(parts, "e")} as root_id
      from ${schemaName}.${MEMBERSHIPS_FOR}(uid) e
    )${itemsCte},
    pdk_fixed as (
      select ${fixed} as bytes from ${fixedFrom}
    )${ranked}
  select
    (select pdk_roles.held from pdk_roles),
    ${keptSelect}
    (select bytes from pdk_fixed)${teamsConfig === undefined ? "" : ",\n    (select pdk_teams.team_ids from pdk_teams)"}${parts.version ? ",\n    (select pdk_version.ver from pdk_version)" : ""}
  into held, kept, truncated, in_active, used${teamsConfig === undefined ? "" : ", team_ids"}${parts.version ? ", ver" : ""};`;
  const applyHeld = `  claims := jsonb_set(claims, '{roles}', held);
  if jsonb_array_length(held) = 1 then
    claims := jsonb_set(claims, '{user_role}', held -> 0);
  elsif jsonb_array_length(held) > 1 then
    claims := jsonb_set(claims, '{user_role}', held);
  end if;
  claims := jsonb_set(claims, '{memberships}', kept);`;
  const incoming = "event -> 'claims'";
  const fastBlock = parts.refreshReuse
    ? `
  -- a refresh whose token carries the current authz_ver keeps the roles, memberships and teams it holds; any doubt reads them again
  if event ->> 'authentication_method' = 'token_refresh'
    and not truncated
    and jsonb_typeof(${incoming} -> 'authz_ver') = 'number'
    and jsonb_typeof(${incoming} -> 'roles') = 'array'
    and jsonb_typeof(${incoming} -> 'memberships') in ('array', 'object')
    and not (${incoming} ? 'memberships_truncated')${teamsConfig === undefined ? "" : `\n    and not (${incoming} ? 'team_ids_truncated')`} then
    select coalesce((select v.version from ${versionTable} v where v.user_id = uid), 0) into ver;
    if (${incoming} ->> 'authz_ver')::numeric = ver then
      held := ${incoming} -> 'roles';
      kept := ${incoming} -> 'memberships';${teamsConfig === undefined ? "" : `\n      team_ids := case when jsonb_typeof(${incoming} -> 'team_ids') = 'array' then ${incoming} -> 'team_ids' else '[]'::jsonb end;`}
      if used + 2 * octet_length(held::text) + octet_length(kept::text)${teamsConfig === undefined ? "" : " + octet_length(team_ids::text)"} + coalesce(octet_length(to_jsonb(active)::text), 0) + octet_length(ver::text) + ${parts.customRoles === undefined ? "0" : "20"} + 2 <= budget then
        fast := true;
      end if;
    end if;
  end if;`
    : "";
  const oneQuery = parts.refreshReuse
    ? `${fastBlock}
  if fast then
    in_active := active is not null and (
      case jsonb_typeof(kept)
        when 'object' then exists (
          select 1 from jsonb_array_elements(coalesce(kept -> 'e', '[]'::jsonb)) as x(e)
          where kept -> 's' ->> ((x.e ->> 0)::int) = ${quoteLiteral(parts.root)} and x.e ->> 1 = ${shortIdSql("active")}
        ) or exists (
          select 1 from jsonb_array_elements(coalesce(kept -> 'o', '[]'::jsonb)) as e(entry) where ${entryTenantSql(parts, "e")} = active
        )
        else exists (
          select 1 from jsonb_array_elements(kept) as e(entry) where ${entryTenantSql(parts, "e")} = active
        )
      end
    );
  else
${readQuery.replaceAll(/^/gmu, "  ")}
  end if;
${applyHeld}`
    : `${readQuery}\n${applyHeld}`;
  const slim =
    parts.oauth === "slim"
      ? `
  -- a token for an OAuth client (client_id) gets no memberships, roles or attrs: the client acts for a scope the user granted, not as the user
  if coalesce(claims ->> 'client_id', '') <> '' then
    claims := claims - 'memberships_truncated' - 'attrs' - 'user_role' - 'authz_ver'${dropTeams}${dropSuspendedIn} - ${quoteLiteral(parts.tenantClaim)}${dropCustom}${dropExtra};
    claims := claims || jsonb_build_object('roles', '[]'::jsonb, 'memberships', '[]'::jsonb);
    return jsonb_set(event, '{claims}', claims);
  end if;`
      : "";
  const dropIssued = parts.refreshReuse
    ? ` - 'user_role' - ${quoteLiteral(parts.tenantClaim)}`
    : "";
  return `create or replace function ${fn}(event jsonb)
returns jsonb
language plpgsql
stable${parts.hook.security === "definer" ? "\nsecurity definer" : ""}
set search_path = ''
as $$
declare
  claims jsonb := event -> 'claims';
  uid uuid := (event ->> 'user_id')::uuid;
  active text;
  held jsonb;
  kept jsonb := '[]'::jsonb;
  truncated boolean := false;
  in_active boolean := false;
  budget integer := ${String(parts.budget)};
  used integer := 0;${teamsConfig === undefined ? "" : "\n  team_ids jsonb := '[]'::jsonb;\n  team_truncated boolean := false;"}${parts.tenants === undefined && !parts.disabledIn ? "" : "\n  suspended jsonb;"}${typedUsers(parts)}${plan === undefined ? "" : "\n  attrs jsonb;"}${parts.extra.length === 0 ? "" : "\n  extra jsonb;"}${parts.version ? "\n  ver bigint;" : ""}${parts.refreshReuse ? "\n  fast boolean := false;" : ""}${parts.before.length === 0 ? "" : "\n  checked jsonb;"}
begin${beforeSql(parts.before)}${contactSql(parts)}${suspended}${slim}
  claims := claims - 'attrs'${dropTeams}${dropCustom}${dropExtra}${dropIssued};
  active := ${parts.active.sql};${defaultTenantSql(parts, schemaName)}${attrs}
${oneQuery}${teams}${suspendedIn}
  if truncated then
    claims := jsonb_set(claims, '{memberships_truncated}', 'true'::jsonb);
  else
    claims := claims - 'memberships_truncated';
  end if;
  if in_active then
    claims := jsonb_set(claims, ${quoteLiteral(`{${parts.tenantClaim}}`)}, to_jsonb(active));${customVersion}
  end if;${extra}${versionClaim}${validateSql(parts)}
  return jsonb_set(event, '{claims}', claims);
end;
$$;`;
}

/**
 * `rls.contacts.table`: the `principal_kind` claim, written before any early
 * return so a suspended contact or an OAuth client acting for one still carries
 * it. A claim the incoming token holds is dropped first.
 */
function contactSql(parts: Parts): string {
  const contacts = parts.contacts;
  if (contacts === undefined) {
    return "";
  }
  return `
  -- rls.contacts.table: a contact gets principal_kind, which narrows its writes in RLS and in process
  claims := claims - ${quoteLiteral(CONTACT_WRITES.claim)};
  if exists (select 1 from ${quoteQualified(contacts.table)} c where c.${quoteIdent(contacts.user)}::text = uid::text) then
    claims := jsonb_set(claims, ${quoteLiteral(`{${CONTACT_WRITES.claim}}`)}, to_jsonb(${quoteLiteral(CONTACT_WRITES.value)}::text));
  end if;`;
}

/**
 * `supabase.hook.defaultTenant: "first"`: with no stored active tenant, the
 * tenant the incoming token named, else the user's first membership in the
 * first scope. The membership check that follows drops either when the user no
 * longer holds it.
 */
function defaultTenantSql(parts: Parts, schemaName: string): string {
  if (
    parts.hook.defaultTenant === false ||
    parts.hook.activeTenant === "request"
  ) {
    return "";
  }
  const first = entryTenantSql(parts, "e");
  return `
  -- supabase.hook.defaultTenant: with no stored active tenant, the one the token named, else the first membership
  if active is null then
    active := coalesce(
      event -> 'claims' ->> ${quoteLiteral(parts.tenantClaim)},
      (select ${first} from ${schemaName}.${MEMBERSHIPS_FOR}(uid) e where ${first} is not null order by e.ord, 1 limit 1)
    );
  end if;`;
}

/** Everything the hook grants `supabase_auth_admin`, and the execute revoke. */
export function grantsSql(parts: Parts): string {
  const schema = quoteIdent(parts.schema);
  const fn = `${schema}.custom_access_token_hook`;
  if (parts.hook.security === "definer") {
    return `-- supabase_auth_admin: execute only; the hook reads with its owner's rights
revoke execute on function ${fn}(jsonb) from authenticated, anon, public;
grant usage on schema ${schema} to supabase_auth_admin;
grant execute on function ${fn}(jsonb) to supabase_auth_admin;${extraRevokesSql(parts.extra, parts.before)}`;
  }
  return [
    `-- supabase_auth_admin: the grants and read policies the hook needs
grant usage on schema ${schema} to supabase_auth_admin;
grant execute on function ${fn}(jsonb) to supabase_auth_admin;
revoke execute on function ${fn}(jsonb) from authenticated, anon, public;${extraGrantsSql(parts.extra)}${beforeGrantsSql(parts.before, parts.extra)}${customRolesGrantsSql(parts)}${entriesGrantsSql(parts)}${memberForGrantsSql(parts)}${validateGrantsSql(parts)}`,
    readsSql(parts),
    parts.version
      ? authAdminRead(`${parts.schema}.${AUTHZ_VERSION_TABLE}`, "version")
      : "",
  ]
    .filter((chunk) => chunk !== "")
    .join("\n");
}

/**
 * The hook reads the active tenant's custom-role version through the definer
 * function.
 */
function customRolesGrantsSql(parts: Parts): string {
  return parts.customRoles === undefined
    ? ""
    : `\ngrant execute on function ${quoteIdent(parts.schema)}.custom_roles_version_for(${parts.customRoles.tenantType}) to supabase_auth_admin;`;
}

/**
 * A definer hook calls `hook.claims` and `hook.before` functions as its owner,
 * so they need no grant; they are still revoked from the client roles.
 */
function extraRevokesSql(
  extra: readonly ExtraClaim[],
  before: readonly string[],
): string {
  return [
    ...extra.map(
      (entry) =>
        `\nrevoke all on function ${quoteTable(entry.fn)}(uuid) from public, anon, authenticated;`,
    ),
    ...before.map(
      (fn) =>
        `\nrevoke all on function ${quoteTable(fn)}(jsonb) from public, anon, authenticated;`,
    ),
  ].join("");
}

function extraGrantsSql(extra: readonly ExtraClaim[]): string {
  const schemas = [...new Set(extra.map((entry) => entry.fn.split(".")[0]))];
  return [
    ...schemas.map(
      (name) =>
        `\ngrant usage on schema ${quoteIdent(name ?? "")} to supabase_auth_admin;`,
    ),
    ...extra.map(
      (entry) =>
        `\nrevoke all on function ${quoteTable(entry.fn)}(uuid) from public, anon, authenticated;\ngrant execute on function ${quoteTable(entry.fn)}(uuid) to supabase_auth_admin;`,
    ),
  ].join("");
}

function beforeGrantsSql(
  before: readonly string[],
  extra: readonly ExtraClaim[],
): string {
  const granted = new Set(extra.map((entry) => entry.fn.split(".")[0]));
  const schemas = [...new Set(before.map((fn) => beforeFirst(fn, ".")))].filter(
    (name) => !granted.has(name),
  );
  return [
    ...schemas.map(
      (name) =>
        `\ngrant usage on schema ${quoteIdent(name)} to supabase_auth_admin;`,
    ),
    ...before.map(
      (fn) =>
        `\nrevoke all on function ${quoteTable(fn)}(jsonb) from public, anon, authenticated;\ngrant execute on function ${quoteTable(fn)}(jsonb) to supabase_auth_admin;`,
    ),
  ].join("");
}

/**
 * Execute on each `member_<scope>_ids_for` for the `hook.claims` functions,
 * which run as `supabase_auth_admin` and may call them, and on a team scope's
 * one when `hook.teams` reads it for `team_ids`. Only then: the grant needs the
 * helpers migration applied first, and a hook that calls none does not. The
 * helpers file grants the same on a database that has the role.
 */
function memberForGrantsSql(parts: Parts): string {
  const { schema, memberFor } = parts.helpers;
  const granted =
    parts.extra.length > 0
      ? memberFor
      : memberFor.filter(
          (scope) => parts.hook.teams !== undefined && isTeamScope(scope),
        );
  if (granted.length === 0) {
    return "";
  }
  return [
    ...(schema === parts.schema
      ? []
      : [
          `\ngrant usage on schema ${quoteIdent(schema)} to supabase_auth_admin;`,
        ]),
    ...granted.map(
      (scope) =>
        `\ngrant execute on function ${quoteIdent(schema)}.${memberForHelper(scope)}(${isTeamScope(scope) ? "uuid, text" : "uuid"}) to supabase_auth_admin;`,
    ),
  ].join("");
}

/**
 * The tables the invoker hook reads in its own body: the `attrs` table and the
 * suspended-user table. Memberships and global roles come through the `security
 * definer` readers, so their tables get no grant.
 */
function readsSql(parts: Parts): string {
  const reads = new Map<string, string>();
  if (parts.attrs?.table !== undefined && parts.attrs.columns.length > 0) {
    reads.set(parts.attrs.table, reads.get(parts.attrs.table) ?? "attrs");
  }
  if (parts.users !== undefined) {
    reads.set(
      parts.users.table,
      reads.get(parts.users.table) ?? "status_users",
    );
  }
  if (parts.contacts !== undefined) {
    reads.set(
      parts.contacts.table,
      reads.get(parts.contacts.table) ?? "contacts",
    );
  }
  const schemas = new Set(
    [...reads.keys()]
      .map((name) => (name.includes(".") ? name.split(".")[0] : "public"))
      .filter(
        (schema): schema is string =>
          schema !== undefined && schema !== parts.schema && schema !== "auth",
      ),
  );
  return [
    ...[...schemas].map(
      (schema) =>
        `grant usage on schema ${quoteIdent(schema)} to supabase_auth_admin;`,
    ),
    ...[...reads].map(([name, label]) => authAdminRead(name, label)),
  ].join("\n");
}

export function managedSql(parts: Parts): string {
  const managed = parts.sources.filter(
    (source) => source.sql.managed !== undefined,
  );
  if (managed.length === 0) {
    return "";
  }
  const schema = quoteIdent(parts.schema);
  const guard = `${schema}.permdock_protect_managed`;
  const triggers = managed
    .map(
      (
        source,
      ) => `drop trigger if exists ${quoteIdent(MANAGED_TRIGGER)} on ${quoteQualified(source.sql.table)};
create trigger ${quoteIdent(MANAGED_TRIGGER)}
  before insert or update or delete on ${quoteQualified(source.sql.table)}
  for each row execute function ${guard}(${quoteLiteral(source.sql.managed ?? "")});`,
    )
    .join("\n");
  return `-- memberships the identity provider owns: clients (anon, authenticated) cannot write them
create or replace function ${guard}()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  column_name text := tg_argv[0];
begin
  if current_user in ('anon', 'authenticated') and (
    column_name = ''
    or (tg_op <> 'INSERT' and to_jsonb(old) ->> column_name = 'idp')
    or (tg_op <> 'DELETE' and to_jsonb(new) ->> column_name = 'idp')
  ) then
    raise exception 'PermDock: % rows managed by the identity provider cannot be changed here', tg_table_name
      using errcode = '42501';
  end if;
  return coalesce(new, old);
end;
$$;
${triggers}`;
}

/** The `config.toml` block that enables the hook and bounds token staleness. */
export function configToml(schema: string, jwtExpiry: number): string {
  return `[auth]
jwt_expiry = ${String(jwtExpiry)}

[auth.hook.custom_access_token]
enabled = true
uri = "${hookUri(schema)}"`;
}

/**
 * The Supabase config block that enables the hook, in the format of the
 * project's config file (`config.json`, `config.jsonc` or `config.toml`, as the
 * CLI prefers them), with the file to add it to. A project with none gets
 * TOML.
 */
export function configBlock(
  cwd: string,
  schema: string,
  jwtExpiry: number,
): { readonly file: string; readonly text: string } {
  const dir = supabaseDir(cwd);
  const found = supabaseConfigFile(join(cwd, dir, ".."));
  const file = posix.join(dir, basename(found?.file ?? "config.toml"));
  if (found === undefined || found.format === "toml") {
    return { file, text: configToml(schema, jwtExpiry) };
  }
  const block = {
    auth: {
      jwt_expiry: jwtExpiry,
      hook: { custom_access_token: { enabled: true, uri: hookUri(schema) } },
    },
  };
  return { file, text: JSON.stringify(block, null, 2) };
}

export const BUDGET_MEASURE =
  "octet_length(roles::text) + octet_length(user_role::text) + octet_length(memberships::text) + octet_length(team_ids::text) + octet_length(attrs::text) + octet_length(active_tenant::text) + 20 + octet_length(authz_ver::text)";

export type HookOverrides = {
  readonly activeFrom?: string;
  readonly budget?: string;
  readonly schema?: string;
};

/** `rls.plans` for the hook: `jwt` mode only, where the claim is the source. */
function hookPlans(config: PermDockConfig): Parts["plans"] {
  const plans = config.rls?.plans;
  if (plans === undefined || resolveAuthorize(config) !== "jwt") {
    return undefined;
  }
  quoteQualified(plans.table);
  for (const column of [plans.tenant, plans.plan, plans.expiresAt]) {
    if (column !== undefined) {
      quoteIdent(column);
    }
  }
  return {
    table: plans.table,
    tenant: plans.tenant,
    plan: plans.plan,
    ...(plans.expiresAt === undefined ? {} : { expiresAt: plans.expiresAt }),
  };
}

/**
 * `rls.contacts.table` for the hook, in both modes: in-process checks read the
 * claim.
 */
function hookContacts(config: PermDockConfig): Parts["contacts"] {
  const contacts = config.rls?.contacts;
  if (contacts?.table === undefined) {
    return undefined;
  }
  const user = contacts.user ?? "user_id";
  quoteQualified(contacts.table);
  quoteIdent(user);
  return { table: contacts.table, user };
}

export function hookParts(
  scopes: readonly Scope[],
  config: PermDockConfig,
  overrides: HookOverrides,
): Parts {
  const hook = config.supabase?.hook;
  if (hook === undefined) {
    throw configError(
      "PermDock CLI: the supabaseHook plugin needs supabase.hook in permdock.config.ts",
    );
  }
  const root = rootScope(scopes) ?? "tenant";
  const suspension = checkSuspension(
    hook.suspension ?? config.rls?.suspension,
    scopes,
  );
  const schema =
    overrides.schema ?? hook.schema ?? config.rls?.schema ?? PERMDOCK_SCHEMA;
  quoteIdent(schema);
  const tenantClaim = config.rls?.tenantClaim ?? supabaseTenantClaim;
  const extraPlan = extraClaimsPlan(hook.claims, tenantClaim);
  const sources = hookMemberships(
    hook.memberships,
    config.rls?.memberships,
    scopes,
    suspension,
  );
  checkSources({ sources, scopes });
  const tenants = suspension?.scopes?.[root];
  const claimed = membershipsClaim(hook, resolveAuthorize(config));
  const parts: Parts = {
    schema,
    scopes,
    root,
    sources,
    budget: positiveInteger(
      overrides.budget ?? hook.budget ?? supabaseMembershipsBudget,
      "budget",
    ),
    membershipsClaim: claimed,
    version: hook.version !== false,
    refreshReuse:
      refreshReuse(
        hook,
        sources,
        hook.version !== false,
        suspension?.users?.table,
        tenants?.table,
      ) && claimed,
    oauth: oauthMode(hook),
    broadcast:
      hook.version === false || hook.broadcast === false
        ? undefined
        : {
            topic: hook.broadcast?.topic ?? AUTHZ_TOPIC,
            receivePolicy: hook.broadcast?.receivePolicy ?? true,
          },
    jwtExpiry: positiveInteger(hook.jwtExpiry ?? 900, "jwtExpiry"),
    tenantClaim,
    customRoles:
      customRolesOn(config.rls) && resolveAuthorize(config) === "database"
        ? {
            tenantType: sqlType(firstScopeType(config.rls?.scopeTypes, scopes)),
          }
        : undefined,
    users: suspension?.users,
    plans: hookPlans(config),
    contacts: hookContacts(config),
    tenants,
    disabledIn: sources.some(
      (source) =>
        source.sql.disables === true &&
        source.sql.selectSuspended !== undefined,
    ),
    tenantType: sqlType(firstScopeType(config.rls?.scopeTypes, scopes)),
    hook,
    roles:
      hook.roles === false
        ? undefined
        : globalRoleSource(
            hook.roles ??
              config.rls?.roles ?? { table: `${schema}.user_roles` },
            "public",
            "r",
            config.rls?.customRoleWrites?.roles,
          ),
    active: activeFromSql(overrides.activeFrom ?? hook.activeFrom, root),
    activeFrom: activeSource(overrides.activeFrom ?? hook.activeFrom, root),
    attrs: hook.attrs === undefined ? undefined : attrsPlan(hook.attrs),
    extra: extraPlan.claims,
    before: beforePlan(hook.before),
    ...(config.rls?.manages === undefined
      ? {}
      : {
          manages: Object.entries(config.rls.manages).flatMap(
            ([key, entry]) => {
              const scope = resolveScope(scopes, key);
              if (scope === undefined) {
                return [];
              }
              return [
                {
                  scope,
                  table: qualifySqlTable(entry.table),
                  column: entry.column,
                },
              ];
            },
          ),
        }),
    helpers: {
      schema: config.rls?.schema ?? PERMDOCK_SCHEMA,
      ...memberForPlan({
        scopes,
        ...(config.rls?.memberships === undefined
          ? {}
          : { memberships: config.rls.memberships }),
        memberSources: membershipSourcesOf(config),
      }),
    },
  };
  if (parts.attrs !== undefined && parts.attrs.errors.length > 0) {
    throw configError(`PermDock CLI: ${parts.attrs.errors.join("; ")}`);
  }
  if (extraPlan.errors.length > 0) {
    throw configError(`PermDock CLI: ${extraPlan.errors.join("; ")}`);
  }
  quoteIdent(parts.tenantClaim);
  return parts;
}
