SET local check_function_bodies = off;

CREATE SCHEMA "permdock";

CREATE TABLE "permdock"."permdock_authz_version" (
  "user_id" uuid   NOT NULL,
  "version" bigint NOT NULL DEFAULT 0,
  CONSTRAINT "permdock_authz_version_pkey" PRIMARY KEY (user_id)
);

ALTER TABLE "permdock"."permdock_authz_version"
  ENABLE ROW LEVEL SECURITY;

CREATE TABLE "permdock"."role_permissions" (
  "role"       text NOT NULL,
  "permission" text NOT NULL,
  "grant_key"  text NOT NULL,
  "scope"      text NOT NULL,
  "effect"     text NOT NULL DEFAULT 'allow'::text,
  CONSTRAINT "role_permissions_effect_check" CHECK ((effect = ANY (ARRAY['allow'::text, 'deny'::text]))),
  CONSTRAINT "role_permissions_pkey" PRIMARY KEY (ROLE, grant_key, scope),
  CONSTRAINT "role_permissions_scope_check" CHECK ((scope ~ '^[a-z][a-z0-9_]*$'::text))
);

ALTER TABLE "permdock"."role_permissions"
  ENABLE ROW LEVEL SECURITY;

CREATE TABLE "permdock"."user_roles" (
  "user_id" uuid NOT NULL,
  "role"    text NOT NULL,
  CONSTRAINT "user_roles_pkey" PRIMARY KEY (user_id, ROLE)
);

ALTER TABLE "permdock"."user_roles"
  ENABLE ROW LEVEL SECURITY;

CREATE TABLE "public"."organization_members" (
  "organization_id" uuid NOT NULL,
  "user_id"         uuid NOT NULL,
  "role"            text NOT NULL,
  CONSTRAINT "organization_members_pkey" PRIMARY KEY (organization_id, user_id),
  CONSTRAINT "organization_members_role_check" CHECK ((role = ANY (ARRAY['owner'::text, 'member'::text, 'viewer'::text])))
);

ALTER TABLE "public"."organization_members"
  ENABLE ROW LEVEL SECURITY;

CREATE TABLE "public"."organizations" (
  "id"   uuid NOT NULL DEFAULT gen_random_uuid(),
  "name" text NOT NULL,
  CONSTRAINT "organizations_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."organizations"
  ENABLE ROW LEVEL SECURITY;

CREATE TABLE "public"."projects" (
  "id"              uuid NOT NULL DEFAULT gen_random_uuid(),
  "organization_id" uuid NOT NULL,
  "name"            text NOT NULL,
  CONSTRAINT "projects_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."projects"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."projects" FROM "anon";

CREATE OR REPLACE FUNCTION permdock.authz_version_for (
  p_user uuid
)
  RETURNS bigint
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  uid uuid := p_user;
  ver bigint;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  ver := coalesce(ver, 0);
  return ver;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.custom_access_token_hook (
  event jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
declare
  claims jsonb := event -> 'claims';
  uid uuid := (event ->> 'user_id')::uuid;
  active text;
  held jsonb;
  kept jsonb := '[]'::jsonb;
  truncated boolean := false;
  in_active boolean := false;
  budget integer := 384;
  used integer := 0;
  ver bigint;
  fast boolean := false;
begin
  claims := claims - 'attrs' - 'user_role' - 'tenant_id';
  active := claims -> 'app_metadata' ->> 'active_organization';
  -- supabase.hook.defaultTenant: with no stored active tenant, the one the token named, else the first membership
  if active is null then
    active := coalesce(
      event -> 'claims' ->> 'tenant_id',
      (select case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end from "permdock".memberships_for(uid) e where case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end is not null order by e.ord, 1 limit 1)
    );
  end if;

  -- a refresh whose token carries the current authz_ver keeps the roles, memberships and teams it holds; any doubt reads them again
  if event ->> 'authentication_method' = 'token_refresh'
    and not truncated
    and jsonb_typeof(event -> 'claims' -> 'authz_ver') = 'number'
    and jsonb_typeof(event -> 'claims' -> 'roles') = 'array'
    and jsonb_typeof(event -> 'claims' -> 'memberships') in ('array', 'object')
    and not (event -> 'claims' ? 'memberships_truncated') then
    select coalesce((select v.version from "permdock"."permdock_authz_version" v where v.user_id = uid), 0) into ver;
    if (event -> 'claims' ->> 'authz_ver')::numeric = ver then
      held := event -> 'claims' -> 'roles';
      kept := event -> 'claims' -> 'memberships';
      if used + 2 * octet_length(held::text) + octet_length(kept::text) + coalesce(octet_length(to_jsonb(active)::text), 0) + octet_length(ver::text) + 0 + 2 <= budget then
        fast := true;
      end if;
    end if;
  end if;
  if fast then
    in_active := active is not null and (
      case jsonb_typeof(kept)
        when 'object' then exists (
          select 1 from jsonb_array_elements(coalesce(kept -> 'e', '[]'::jsonb)) as x(e)
          where kept -> 's' ->> ((x.e ->> 0)::int) = 'organization' and x.e ->> 1 = case when active ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then translate(rtrim(encode(decode(replace(active, '-', ''), 'hex'), 'base64'), '='), '+/', '-_') else '=' || active end
        ) or exists (
          select 1 from jsonb_array_elements(coalesce(kept -> 'o', '[]'::jsonb)) as e(entry) where case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end = active
        )
        else exists (
          select 1 from jsonb_array_elements(kept) as e(entry) where case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end = active
        )
      end
    );
  else
    -- one statement reads the roles, the memberships and the authorization version; the budget counts every slice
    with pdk_roles as (
        select "permdock".global_roles_for(uid) as held
      ),
      pdk_version as (
        select coalesce((select v.version from "permdock"."permdock_authz_version" v where v.user_id = uid), 0) as ver
      ),
      pdk_entries as (
        select e.ord, e.entry, case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end as root_id
        from "permdock".memberships_for(uid) e
      ),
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
              case when (p.entry ->> 'id') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then translate(rtrim(encode(decode(replace((p.entry ->> 'id'), '-', ''), 'hex'), 'base64'), '='), '+/', '-_') else '=' || (p.entry ->> 'id') end,
              coalesce((select a.n - 1 from jsonb_array_elements_text(t.v) with ordinality as a(v, n) where a.v = p.entry ->> 'via'), -1)
            ) || coalesce((
              select jsonb_agg(b.n - 1 order by q.o)
              from jsonb_array_elements_text(p.entry -> 'roles') with ordinality as q(v, o)
              join jsonb_array_elements_text(t.r) with ordinality as b(v, n) on b.v = q.v
            ), '[]'::jsonb)
          else p.entry end as item
        from pdk_plain p, pdk_tables t
      ),
      pdk_fixed as (
        select used + octet_length(pdk_roles.held::text) + octet_length(pdk_tables.s::text) + octet_length(pdk_tables.r::text) + octet_length(pdk_tables.v::text) + 44 + octet_length(case jsonb_array_length(pdk_roles.held) when 0 then '' when 1 then (pdk_roles.held -> 0)::text else pdk_roles.held::text end) + coalesce(octet_length(to_jsonb(active)::text), 0) + octet_length(pdk_version.ver::text) as bytes from pdk_roles, pdk_version, pdk_tables
      ),
      pdk_ranked as (
        select x.entry, x.item, x.plain, x.root_id is not distinct from active as current,
          row_number() over w as n,
          sum(octet_length(x.item::text)) over w as bytes
        from pdk_items x
        window w as (
          order by (x.root_id is not distinct from active) desc, x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text
          rows between unbounded preceding and current row
        )
      ),
      pdk_kept as (
        select r.* from pdk_ranked r, pdk_fixed f where f.bytes + 2 + r.bytes + 2 * (r.n - 1) <= budget
      )
    select
      (select pdk_roles.held from pdk_roles),
      (select case when count(*) = 0 then '[]'::jsonb else jsonb_strip_nulls(jsonb_build_object(
          's', nullif((select t.s from pdk_tables t), '[]'::jsonb), 'r', nullif((select t.r from pdk_tables t), '[]'::jsonb), 'v', nullif((select t.v from pdk_tables t), '[]'::jsonb),
          'e', nullif(coalesce(jsonb_agg(k.item order by k.n) filter (where k.plain), '[]'::jsonb), '[]'::jsonb),
          'o', nullif(coalesce(jsonb_agg(k.item order by k.n) filter (where not k.plain), '[]'::jsonb), '[]'::jsonb)
        )) end from pdk_kept k),
      truncated or (select count(*) from pdk_ranked) > (select count(*) from pdk_kept),
      active is not null and coalesce((select bool_or(k.current) from pdk_ranked k), false),
      (select bytes from pdk_fixed),
      (select pdk_version.ver from pdk_version)
    into held, kept, truncated, in_active, used, ver;
  end if;
  claims := jsonb_set(claims, '{roles}', held);
  if jsonb_array_length(held) = 1 then
    claims := jsonb_set(claims, '{user_role}', held -> 0);
  elsif jsonb_array_length(held) > 1 then
    claims := jsonb_set(claims, '{user_role}', held);
  end if;
  claims := jsonb_set(claims, '{memberships}', kept);
  if truncated then
    claims := jsonb_set(claims, '{memberships_truncated}', 'true'::jsonb);
  else
    claims := claims - 'memberships_truncated';
  end if;
  if in_active then
    claims := jsonb_set(claims, '{tenant_id}', to_jsonb(active));
  end if;
  claims := jsonb_set(claims, '{authz_ver}', to_jsonb(ver));
  return jsonb_set(event, '{claims}', claims);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.global_roles_for (
  p_user uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_roles_user "permdock"."user_roles"."user_id"%type := p_user;
  held jsonb;
begin
  select coalesce(jsonb_agg(distinct r."role"::text order by r."role"::text) filter (where r."role"::text is not null), '[]'::jsonb)
    into held
    from "permdock"."user_roles" r
    where r."user_id" = v_roles_user;
  return held;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.grant_keys (
  p_permission text,
  p_scope      text,
  p_effect     text DEFAULT 'allow'::text
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
begin
  return query
  select k.grant_key
  from "permdock".permission_keys k
  where k.scope = p_scope
    and k.permission = p_permission
    and k.effect = pg_catalog.replace(p_effect, 'conditioned-', '')
    and k.conditioned = (p_effect in ('conditioned-allow', 'conditioned-deny'));
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.member_organization_ids()
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  select distinct m."organization_id"::uuid
  from "public"."organization_members" m
  where m."user_id" = (select "permdock".permdock_user_id())
    and m."role" is not null;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.member_organization_ids_for (
  p_user uuid
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  select distinct m."organization_id"::uuid
  from "public"."organization_members" m
  where m."user_id" = p_user
    and m."role" is not null;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.members_of (
  p_scope text,
  p_id    text
)
  RETURNS jsonb
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce(jsonb_agg(jsonb_build_object(
      'principal', jsonb_build_object('id', s.user_id),
      'membership', jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats
      ))
    ) order by s.user_id, s.roles::text), '[]'::jsonb)
  from (
      select m."user_id"::text as user_id, 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
      from "public"."organization_members" m
      where $1::text = 'organization' and m."organization_id"::text = $2::text
      group by m."user_id", m."organization_id"
      having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) s
$function$;

CREATE OR REPLACE FUNCTION permdock.memberships_for (
  p_user uuid
)
  RETURNS TABLE (
    ord   integer,
    entry jsonb
  )
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_members"."user_id"%type := p_user;
begin
  return query
  select x.ord, x.entry
  from (
    select 0 as ord,
      (case when s.scope = 'organization' then s.id else s.within ->> 'organization' end) as tenant,
      jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats
      )) as entry
    from (
      select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
      from "public"."organization_members" m
      where m."user_id" = v_user_0
      group by m."organization_id"
      having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
    ) s
  ) x;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.memberships_for (
  p_user   uuid,
  p_tenant text
)
  RETURNS TABLE (
    ord   integer,
    entry jsonb
  )
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_members"."user_id"%type := p_user;
begin
  return query
  select x.ord, x.entry
  from (
    select 0 as ord,
      (case when s.scope = 'organization' then s.id else s.within ->> 'organization' end) as tenant,
      jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats
      )) as entry
    from (
      select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
      from "public"."organization_members" m
      where m."user_id" = v_user_0
      group by m."organization_id"
      having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
    ) s
  ) x
  where x.tenant = p_tenant;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_bootstrap_permissions (
  p_tenant text DEFAULT NULL::text
)
  RETURNS jsonb
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$
  with pdk_k(key, n) as (
    select k.key, (k.n - 1)::integer
    from unnest(array['project.create', 'project.delete', 'project.list', 'project.read', 'project.update']::text[]) with ordinality as k(key, n)
  ),
  pdk_t(id) as (
    select t.id from "permdock".member_organization_ids() as t(id)
    where p_tenant is null or t.id::text = p_tenant
  ),
  pdk_p(n) as (
    select k.n from "permdock".permitted_organization_permission_keys(null::uuid) h(key) join pdk_k k on k.key = h.key
    where exists (
      select 1 from "permdock".permission_keys v
      where v.permission = k.key and v.scope = 'global' and v.effect = 'allow' and not v.conditioned
    )
  )
  select jsonb_strip_nulls(jsonb_build_object(
    'apiVersion', 1,
    'form', 'compact',
    'keys', coalesce((select jsonb_agg(k.key order by k.n) from pdk_k k), '[]'::jsonb),
    'tenants', coalesce((
      select jsonb_object_agg(t.id::text, (select translate(encode(coalesce(decode(string_agg(lpad(to_hex(coalesce(b.v, 0)), 2, '0'), '' order by g.i), 'hex'), ''::bytea), 'base64'), '+/=' || chr(10), '-_')
      from generate_series(0, 0) g(i)
      left join (
        select x.n / 8 as i, sum(1 << (x.n % 8)) as v from (select k.n from "permdock".permitted_organization_permission_keys(t.id) h(key) join pdk_k k on k.key = h.key) x(n) group by 1
      ) b on b.i = g.i))
      from pdk_t t
    ), '{}'::jsonb),
    'platform', case when exists (select 1 from pdk_p) then (select translate(encode(coalesce(decode(string_agg(lpad(to_hex(coalesce(b.v, 0)), 2, '0'), '' order by g.i), 'hex'), ''::bytea), 'base64'), '+/=' || chr(10), '-_')
      from generate_series(0, 0) g(i)
      left join (
        select x.n / 8 as i, sum(1 << (x.n % 8)) as v from (select p.n from pdk_p p) x(n) group by 1
      ) b on b.i = g.i) end
  ))
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_broadcast_authz_version()
  RETURNS TRIGGER
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  r record;
begin
  if to_regprocedure('realtime.send(jsonb, text, text, boolean)') is not null then
    for r in select * from permdock_new loop
      perform realtime.send(jsonb_build_object('user_id', r.user_id, 'version', r.version), 'changed', 'permdock:authz', true);
      perform realtime.send(jsonb_build_object('user_id', r.user_id, 'version', r.version), 'changed', 'authz:' || r.user_id::text, true);
    end loop;
  end if;
  return null;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_bump_authz_version()
  RETURNS TRIGGER
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  column_name text := tg_argv[0];
  users uuid[] := '{}';
  holder uuid[];
begin
  if tg_op <> 'INSERT' then
    execute format('select coalesce(array_agg(distinct %1$I::text::uuid), ''{}'') from permdock_old where %1$I is not null', column_name)
      into holder;
    users := users || holder;
  end if;
  if tg_op <> 'DELETE' then
    execute format('select coalesce(array_agg(distinct %1$I::text::uuid), ''{}'') from permdock_new where %1$I is not null', column_name)
      into holder;
    users := users || holder;
  end if;
  perform "permdock".permdock_bump_authz_version_for(users);
  return null;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_bump_authz_version_for (
  p_users uuid[]
)
  RETURNS void
  LANGUAGE sql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  insert into "permdock"."permdock_authz_version" as v (user_id, version)
  select distinct u, 1 from unnest(p_users) u
  where u is not null and exists (select 1 from auth.users au where au.id = u)
  on conflict (user_id) do update set version = v.version + 1;
  select set_config(
    'permdock.m.gen',
    (coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0')::int + 1)::text,
    true
  )
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_can_assign (
  p_role     text,
  p_scope_id text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce((select "permdock".permdock_user_id())::text, '') <> '' and (
    exists (
      select 1 from "public"."organization_members" m
      where m."user_id" = (select "permdock".permdock_user_id())
        and m."organization_id"::text = p_scope_id
        and (m."role"::text, p_role) in (values ('owner', 'owner'), ('owner', 'member'), ('owner', 'viewer'))
    )
  )
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_can_assign_any (
  p_role     text,
  p_tenant   uuid,
  p_scope    text,
  p_scope_id text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce("permdock".permdock_can_assign(p_role, case when p_scope = 'global' then null else p_scope_id end), false)
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_can_assign_any_for (
  p_user     uuid,
  p_role     text,
  p_tenant   uuid,
  p_scope    text,
  p_scope_id text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce("permdock".permdock_can_assign_for(p_user, p_role, case when p_scope = 'global' then null else p_scope_id end), false)
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_can_assign_for (
  p_user     uuid,
  p_role     text,
  p_scope_id text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce(p_user::text, '') <> '' and (
    exists (
      select 1 from "public"."organization_members" m
      where m."user_id" = p_user
        and m."organization_id"::text = p_scope_id
        and (m."role"::text, p_role) in (values ('owner', 'owner'), ('owner', 'member'), ('owner', 'viewer'))
    )
  )
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_has (
  p_grant text
)
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return (
  select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb)) and coalesce((
  select exists (
    select 1
    from "permdock".user_roles ur
    where ur.user_id = (select "permdock".permdock_user_id())
      and exists (select 1 from "permdock".role_permissions rp where rp.role = ur.role::text and rp.grant_key = p_grant and rp.scope = 'global')
  )
  ), false)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_has_for (
  p_user  uuid,
  p_grant text
)
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return (
  select exists (
    select 1
    from "permdock".user_roles ur
    where ur.user_id = p_user
      and exists (select 1 from "permdock".role_permissions rp where rp.role = ur.role::text and rp.grant_key = p_grant and rp.scope = 'global')
  )
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_has_permission (
  p_permission text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  select exists (select 1 from "permdock".grant_keys(p_permission, 'global') g(grant_key) where "permdock".permdock_has(g.grant_key))
    and not exists (select 1 from "permdock".grant_keys(p_permission, 'global', 'deny') g(grant_key) where "permdock".permdock_has(g.grant_key))
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_has_permission_for (
  p_user       uuid,
  p_permission text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  select exists (select 1 from "permdock".grant_keys(p_permission, 'global') g(grant_key) where "permdock".permdock_has_for(p_user, g.grant_key))
    and not exists (select 1 from "permdock".grant_keys(p_permission, 'global', 'deny') g(grant_key) where "permdock".permdock_has_for(p_user, g.grant_key))
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_holders_organization()
  RETURNS TRIGGER
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_ids text[] := '{}';
  v_id text;
  v_key "public"."organization_members"."organization_id"%type;
  v_total bigint;
  v_count bigint;
begin
  if tg_op in ('UPDATE', 'DELETE') then
    v_ids := v_ids || old."organization_id"::text;
  end if;
  if tg_op in ('INSERT', 'UPDATE') then
    v_ids := v_ids || new."organization_id"::text;
  end if;
  foreach v_id in array v_ids loop
    continue when v_id is null;
    v_key := v_id;
    select count(*) into v_total from "public"."organization_members" m where m."organization_id" = v_key;
    select count(distinct m."user_id") into v_count
      from "public"."organization_members" m
      where m."organization_id" = v_key
        and m."role"::text = 'owner';
    if v_total > 0 and v_count < 1 then
      raise exception using
        errcode = '23514',
        hint = 'last-holder',
        message = 'permdock: organization ' || v_id || ' keeps at least 1 owner';
    end if;
  end loop;
  return null;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_organization_has (
  p_grant  text,
  p_tenant uuid
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  select p_tenant = any("permdock".permitted_organization_id_array(p_grant))
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_organization_has_active (
  p_grant text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  COST 1000
  SET search_path TO ''
  AS $function$
  select "permdock".permdock_organization_has(p_grant, nullif(((select auth.jwt()) ->> 'tenant_id'), '')::uuid)
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_permission_keys()
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$
  select k.permission from unnest(array['project.create', 'project.delete', 'project.list', 'project.read', 'project.update']::text[]) k(permission) order by 1
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_permission_keys (
  p_scope text
)
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select distinct rp.permission
  from "permdock".role_permissions rp
  where rp.scope = p_scope
    and rp.effect = 'allow'
    and rp.permission = any(array['project.create', 'project.delete', 'project.list', 'project.read', 'project.update']::text[])
  order by 1
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_role_grant_keys (
  p_scope text,
  p_role  text
)
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  ROWS 10
  SET search_path TO ''
  AS $function$
  select rp.grant_key from "permdock".role_permissions rp where rp.role = p_role and rp.scope = p_scope
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_role_permissions (
  p_role     text,
  p_scope    text,
  p_tenant   uuid DEFAULT NULL::uuid,
  p_scope_id text DEFAULT NULL::text
)
  RETURNS TABLE (
    permission text,
    effect     text
  )
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
begin
  perform p_tenant, p_scope_id; -- only a custom role reads them
  return query
  select distinct rp.permission, rp.effect
  from "permdock".role_permissions rp
  where rp.role = p_role and rp.scope = p_scope
  order by 1, 2;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_subject()
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  subject jsonb := "permdock".subject_for((select "permdock".permdock_user_id()));
begin
  if subject is null or (subject ->> 'active') is distinct from 'true' then
    return null;
  end if;
  return subject;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_subject (
  p_tenant text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_tenant uuid;
  subject jsonb;
begin
  if p_tenant is null then
    return null;
  end if;
  begin
    v_tenant := p_tenant::uuid;
  exception when invalid_text_representation then
    return null;
  end;
  subject := "permdock".subject_for((select "permdock".permdock_user_id()), v_tenant);
  if subject is null
    or (subject ->> 'active') is distinct from 'true'
    or (coalesce(jsonb_array_length(subject -> 'memberships'), 0) = 0) then
    return null;
  end if;
  return subject || jsonb_build_object('tenant', v_tenant::text);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_token_current()
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
begin
  return coalesce((
    select to_jsonb(v.version) = (c.j -> 'authz_ver')
      and coalesce(c.j -> 'memberships_truncated', 'false'::jsonb) <> 'true'::jsonb
      and jsonb_typeof(c.j -> 'memberships') in ('array', 'object')
    from "permdock".permdock_authz_version v
    cross join (select auth.jwt() as j) c
    where v.user_id = (select "permdock".permdock_user_id())
  ), false);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_trusted_role_permissions (
  p_role     text,
  p_scope    text,
  p_tenant   uuid DEFAULT NULL::uuid,
  p_scope_id text DEFAULT NULL::text
)
  RETURNS TABLE (
    permission text,
    effect     text
  )
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
begin
  perform p_tenant, p_scope_id; -- only a custom role reads them
  return query
  select distinct rp.permission, rp.effect
  from "permdock".role_permissions rp
  where rp.role = p_role and rp.scope = p_scope
  order by 1, 2;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_user_id()
  RETURNS uuid
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SET search_path TO ''
  AS $function$
  select nullif(
    nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub',
    ''
  )::uuid
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_id_array (
  p_grant text
)
  RETURNS uuid[]
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  select coalesce(array_agg(i), '{}'::uuid[]) from "permdock".permitted_organization_ids(p_grant) i
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids (
  p_grant text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  select (m ->> 'id')::uuid
  from (select coalesce(((select auth.jwt()) -> 'memberships'), (select auth.jwt()) -> 'app_metadata' -> 'memberships') as v) pdk_c
    cross join lateral jsonb_array_elements(
      case jsonb_typeof(pdk_c.v) when 'array' then pdk_c.v when 'object' then (
          select coalesce(jsonb_agg(d.m), '[]'::jsonb)
          from (
            select jsonb_build_object(
              'scope', c.cl -> 's' ->> (x.e ->> 0)::int,
              'id', case when left(x.e ->> 1, 1) = '=' then substr(x.e ->> 1, 2)
                else (encode(decode(translate(x.e ->> 1, '-_', '+/') || '==', 'base64'), 'hex'))::uuid::text end,
              'roles', (
                select coalesce(jsonb_agg(c.cl -> 'r' -> ((r.v #>> '{}')::int)), '[]'::jsonb)
                from jsonb_array_elements(x.e) with ordinality r(v, n)
                where r.n > 3
              )
            ) || case when (x.e ->> 2)::int >= 0
              then jsonb_build_object('via', c.cl -> 'v' ->> (x.e ->> 2)::int)
              else '{}'::jsonb end as m
            from (select pdk_c.v as cl) c
            cross join lateral jsonb_array_elements(coalesce(c.cl -> 'e', '[]'::jsonb)) x(e)
            union all
            select o.m
            from (select pdk_c.v as cl) c
            cross join lateral jsonb_array_elements(coalesce(c.cl -> 'o', '[]'::jsonb)) o(m)
          ) d
        ) else '[]'::jsonb end
    ) m
    cross join lateral jsonb_array_elements_text(
      case jsonb_typeof(m -> 'roles') when 'array' then m -> 'roles' else '[]'::jsonb end
    ) r(role)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and exists (select 1 from "permdock".role_permissions rp where rp.role = r.role and rp.grant_key = p_grant and rp.scope = 'organization')
    and (select "permdock".permdock_token_current())
    and m ->> 'scope' = 'organization'
    and m ->> 'id' is not null
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m ->> 'id' = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and case jsonb_typeof(m -> 'expires_at')
      when 'number' then (m ->> 'expires_at')::numeric > extract(epoch from now())
      else true
    end
  union
  select m."organization_id"::uuid
  from "public"."organization_members" m
  where m."user_id" = (select "permdock".permdock_user_id())
    and not (select "permdock".permdock_token_current())
    and exists (select 1 from "permdock".role_permissions rp where rp.role = m."role"::text and rp.grant_key = p_grant and rp.scope = 'organization')
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''));
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_i(id, grant_key) as materialized (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
  )
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
  )
  except
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission (
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_i(id, grant_key) as materialized (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
  )
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-allow') g(grant_key)
    where p_conditioned
  )
  except
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-deny') g(grant_key)
    where p_conditioned
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission_for (
  p_user       uuid,
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_i(id, grant_key) as materialized (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = p_user
  )
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
  )
  except
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission_for (
  p_user        uuid,
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_i(id, grant_key) as materialized (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = p_user
  )
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-allow') g(grant_key)
    where p_conditioned
  )
  except
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-deny') g(grant_key)
    where p_conditioned
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_for (
  p_user  uuid,
  p_grant text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  select m."organization_id"::uuid
  from "public"."organization_members" m
  where m."user_id" = p_user
    and exists (select 1 from "permdock".role_permissions rp where rp.role = m."role"::text and rp.grant_key = p_grant and rp.scope = 'organization');
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys (
  p_id uuid
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  SET jit TO 'off'
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from "permdock".permission_keys k
    where not k.conditioned and k.scope in ('global', 'organization')
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
  ),
  pdk_g as (
  select g.grant_key
  from (
  select rp.grant_key
  from "permdock".user_roles ur
  cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
  where ur.user_id = (select "permdock".permdock_user_id())
  ) g(grant_key)
  where ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = 'organization' and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select pdk_k.key
  from (select distinct pdk_w.key from pdk_w where pdk_w.effect = 'allow') pdk_k
  where (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'deny'))
    or (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'deny'))
  order by 1;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys (
  p_id   uuid,
  p_keys text[]
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  SET jit TO 'off'
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from "permdock".permission_keys k
    where not k.conditioned and k.scope in ('global', 'organization')
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
    where pdk_m.key in (select k.key from pg_catalog.unnest(p_keys) k(key))
  ),
  pdk_g as (
  select g.grant_key
  from (
  select rp.grant_key
  from "permdock".user_roles ur
  cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
  where ur.user_id = (select "permdock".permdock_user_id())
  ) g(grant_key)
  where ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = 'organization' and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select pdk_k.key
  from (select distinct pdk_w.key from pdk_w where pdk_w.effect = 'allow') pdk_k
  where (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'deny'))
    or (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'deny'))
  order by 1;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys_active (
  p_keys text[]
)
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  COST 1000
  SET search_path TO ''
  AS $function$
  select "permdock".permitted_organization_permission_keys(nullif(((select auth.jwt()) ->> 'tenant_id'), '')::uuid, p_keys)
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys_for (
  p_user uuid,
  p_id   uuid
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  SET jit TO 'off'
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from "permdock".permission_keys k
    where not k.conditioned and k.scope in ('global', 'organization')
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
  ),
  pdk_g as (
  select rp.grant_key
  from "permdock".user_roles ur
  cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
  where ur.user_id = p_user
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = p_user
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = 'organization' and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select pdk_k.key
  from (select distinct pdk_w.key from pdk_w where pdk_w.effect = 'allow') pdk_k
  where (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'deny'))
    or (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'deny'))
  order by 1;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys_for (
  p_user uuid,
  p_id   uuid,
  p_keys text[]
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  SET jit TO 'off'
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from "permdock".permission_keys k
    where not k.conditioned and k.scope in ('global', 'organization')
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
    where pdk_m.key in (select k.key from pg_catalog.unnest(p_keys) k(key))
  ),
  pdk_g as (
  select rp.grant_key
  from "permdock".user_roles ur
  cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
  where ur.user_id = p_user
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = p_user
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = 'organization' and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select pdk_k.key
  from (select distinct pdk_w.key from pdk_w where pdk_w.effect = 'allow') pdk_k
  where (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'global' and pdk_h.effect = 'deny'))
    or (exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'allow') and not exists (select 1 from pdk_h where pdk_h.key = pdk_k.key and pdk_h.scope = 'organization' and pdk_h.effect = 'deny'))
  order by 1;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_users (
  p_permission text,
  p_id         uuid
)
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  with pdk_h(user_id, grant_key) as (
  select m."user_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."organization_id" = p_id
  ),
  pdk_g(user_id, grant_key) as (
    select pdk_u.user_id, pdk_k.grant_key
    from (
      select distinct ur.user_id::uuid
      from "permdock".user_roles ur
      where ur.user_id is not null
    ) pdk_u(user_id)
    cross join lateral (
      select rp.grant_key
      from "permdock".user_roles ur
      cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
      where ur.user_id = pdk_u.user_id
    ) pdk_k(grant_key)
  )
  select h.user_id from pdk_h h
  where h.user_id is not null
    and h.grant_key in (select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key))
  except
  select h.user_id from pdk_h h
  where h.grant_key in (select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key))
  union
  (select gh.user_id from pdk_g gh
  where gh.grant_key in (select g.grant_key from "permdock".grant_keys(p_permission, 'global') g(grant_key))
  except
  select gh.user_id from pdk_g gh
  where gh.grant_key in (select g.grant_key from "permdock".grant_keys(p_permission, 'global', 'deny') g(grant_key)))
  order by 1
$function$;

CREATE OR REPLACE FUNCTION permdock.reachable_organization_ids_by_permission (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
  select r.id from "permdock".permitted_organization_ids_by_permission(p_permission, true) r(id)
$function$;

CREATE OR REPLACE FUNCTION permdock.subject_for (
  p_user uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  uid uuid := p_user;
  held jsonb;
  memberships jsonb;
  custom jsonb := '[]'::jsonb;
  ver bigint;
  claims jsonb := '{}'::jsonb;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;
  held := "permdock".global_roles_for(uid);
  select coalesce(jsonb_agg(x.entry order by x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text), '[]'::jsonb)
    into memberships
    from "permdock".memberships_for(uid) x;
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  ver := coalesce(ver, 0);
  return jsonb_strip_nulls(jsonb_build_object(
    'claims', case when claims = '{}'::jsonb then null else claims end,
    'id', uid::text,
    'active', true,
    'roles', held,
    'memberships', memberships,
    'customRoles', custom,
    'authzVersion', ver
  ));
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.subject_for (
  p_user   uuid,
  p_tenant uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  uid uuid := p_user;
  held jsonb;
  memberships jsonb;
  custom jsonb := '[]'::jsonb;
  ver bigint;
  claims jsonb := '{}'::jsonb;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;
  held := "permdock".global_roles_for(uid);
  select coalesce(jsonb_agg(x.entry order by x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text), '[]'::jsonb)
    into memberships
    from "permdock".memberships_for(uid, p_tenant::text) x;
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  ver := coalesce(ver, 0);
  return jsonb_strip_nulls(jsonb_build_object(
    'claims', case when claims = '{}'::jsonb then null else claims end,
    'id', uid::text,
    'active', true,
    'roles', held,
    'memberships', memberships,
    'customRoles', custom,
    'authzVersion', ver
  ));
end;
$function$;

CREATE OR REPLACE FUNCTION public.permdock_authz_version_for (
  p_user uuid
)
  RETURNS bigint
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$ select "permdock".authz_version_for(p_user) $function$;

REVOKE ALL ON FUNCTION "public"."permdock_authz_version_for"(uuid) FROM PUBLIC, "anon", "authenticated";

CREATE OR REPLACE FUNCTION public.permdock_members_of (
  p_scope text,
  p_id    text
)
  RETURNS jsonb
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$ select "permdock".members_of(p_scope, p_id) $function$;

REVOKE ALL ON FUNCTION "public"."permdock_members_of"(text, text) FROM PUBLIC, "anon", "authenticated";

CREATE OR REPLACE FUNCTION public.permdock_subject_for (
  p_user uuid
)
  RETURNS jsonb
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$ select "permdock".subject_for(p_user) $function$;

REVOKE ALL ON FUNCTION "public"."permdock_subject_for"(uuid) FROM PUBLIC, "anon", "authenticated";

CREATE OR REPLACE FUNCTION public.permdock_subject_for (
  p_user   uuid,
  p_tenant uuid
)
  RETURNS jsonb
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$ select "permdock".subject_for(p_user, p_tenant) $function$;

REVOKE ALL ON FUNCTION "public"."permdock_subject_for"(uuid, uuid) FROM PUBLIC, "anon", "authenticated";

ALTER TABLE "permdock"."permdock_authz_version"
  ADD CONSTRAINT "permdock_authz_version_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

ALTER TABLE "permdock"."user_roles"
  ADD CONSTRAINT "user_roles_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

ALTER TABLE "public"."organization_members"
  ADD CONSTRAINT "organization_members_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

ALTER TABLE "public"."organization_members"
  ADD CONSTRAINT "organization_members_organization_id_fkey" FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

ALTER TABLE "public"."projects"
  ADD CONSTRAINT "projects_organization_id_fkey" FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

CREATE VIEW "permdock"."permission_keys" WITH (security_invoker=true) AS  SELECT permission,
    scope,
    effect,
    grant_key,
    conditioned
   FROM ( VALUES ('project.create'::text,'organization'::text,'allow'::text,'project.create'::text,false), ('project.delete'::text,'organization'::text,'allow'::text,'project.delete'::text,false), ('project.list'::text,'organization'::text,'allow'::text,'project.list'::text,false), ('project.read'::text,'organization'::text,'allow'::text,'project.read'::text,false), ('project.update'::text,'organization'::text,'allow'::text,'project.update'::text,false)) v(permission, scope, effect, grant_key, conditioned);

CREATE INDEX role_permissions_grant_idx ON permdock.role_permissions USING btree (grant_key, effect);

CREATE INDEX organization_members_user_id_idx ON public.organization_members USING btree (user_id);

CREATE INDEX projects_organization_id_idx ON public.projects USING btree (organization_id);

CREATE TRIGGER permdock_authz_version_broadcast_insert
  AFTER INSERT ON permdock.permdock_authz_version REFERENCING NEW TABLE AS permdock_new
  FOR EACH STATEMENT
  EXECUTE FUNCTION permdock.permdock_broadcast_authz_version();

CREATE TRIGGER permdock_authz_version_broadcast_update
  AFTER UPDATE ON permdock.permdock_authz_version REFERENCING NEW TABLE AS permdock_new
  FOR EACH STATEMENT
  EXECUTE FUNCTION permdock.permdock_broadcast_authz_version();

CREATE TRIGGER permdock_authz_version_delete AFTER DELETE ON permdock.user_roles
  REFERENCING OLD TABLE AS permdock_old FOR EACH STATEMENT EXECUTE FUNCTION permdock.permdock_bump_authz_version (
  'user_id'
);

CREATE TRIGGER permdock_authz_version_insert AFTER INSERT ON permdock.user_roles
  REFERENCING NEW TABLE AS permdock_new FOR EACH STATEMENT EXECUTE FUNCTION permdock.permdock_bump_authz_version (
  'user_id'
);

CREATE TRIGGER permdock_authz_version_update AFTER UPDATE ON permdock.user_roles
  REFERENCING OLD TABLE AS permdock_old NEW TABLE AS permdock_new FOR EACH STATEMENT EXECUTE FUNCTION permdock.permdock_bump_authz_version (
  'user_id'
);

CREATE TRIGGER permdock_authz_version_delete AFTER DELETE ON public.organization_members
  REFERENCING OLD TABLE AS permdock_old FOR EACH STATEMENT EXECUTE FUNCTION permdock.permdock_bump_authz_version (
  'user_id'
);

CREATE TRIGGER permdock_authz_version_insert AFTER INSERT ON public.organization_members
  REFERENCING NEW TABLE AS permdock_new FOR EACH STATEMENT EXECUTE FUNCTION permdock.permdock_bump_authz_version (
  'user_id'
);

CREATE TRIGGER permdock_authz_version_update AFTER UPDATE ON public.organization_members
  REFERENCING OLD TABLE AS permdock_old NEW TABLE AS permdock_new FOR EACH STATEMENT EXECUTE FUNCTION permdock.permdock_bump_authz_version (
  'user_id'
);

CREATE CONSTRAINT TRIGGER permdock_holders_organization
  AFTER INSERT OR DELETE OR UPDATE ON public.organization_members DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION permdock.permdock_holders_organization();

CREATE POLICY "permdock_auth_admin_read_version" ON "permdock"."permdock_authz_version"
  FOR SELECT
  TO "supabase_auth_admin"
  USING (true);

CREATE POLICY "projects_delete" ON "public"."projects"
  FOR DELETE
  TO "authenticated"
  USING ((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('project.delete'::text) AS permitted_organization_ids))));

CREATE POLICY "projects_insert" ON "public"."projects"
  FOR INSERT
  TO "authenticated"
  WITH CHECK ((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('project.create'::text) AS permitted_organization_ids))));

CREATE POLICY "projects_select" ON "public"."projects"
  FOR SELECT
  TO "authenticated"
  USING
    (((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('project.read'::text) AS permitted_organization_ids))) OR (organization_id = ANY (ARRAY( SELECT
    permdock.permitted_organization_ids('project.list'::text) AS permitted_organization_ids)))));

CREATE POLICY "projects_update" ON "public"."projects"
  FOR UPDATE
  TO "authenticated"
  USING ((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('project.update'::text) AS permitted_organization_ids))))
  WITH CHECK ((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('project.update'::text) AS permitted_organization_ids))));

REVOKE ALL ON FUNCTION "permdock"."authz_version_for"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."authz_version_for"(uuid) TO "service_role";

REVOKE ALL ON FUNCTION "permdock"."custom_access_token_hook"(jsonb) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."custom_access_token_hook"(jsonb) TO "supabase_auth_admin";

REVOKE ALL ON FUNCTION "permdock"."global_roles_for"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."global_roles_for"(uuid) TO "supabase_auth_admin";

REVOKE ALL ON FUNCTION "permdock"."grant_keys"(text, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."grant_keys"(text, text, text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."member_organization_ids"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."member_organization_ids"() TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."member_organization_ids_for"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."member_organization_ids_for"(uuid) TO "supabase_auth_admin";

REVOKE ALL ON FUNCTION "permdock"."members_of"(text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."members_of"(text, text) TO "service_role";

REVOKE ALL ON FUNCTION "permdock"."memberships_for"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."memberships_for"(uuid) TO "supabase_auth_admin";

REVOKE ALL ON FUNCTION "permdock"."memberships_for"(uuid, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_bootstrap_permissions"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_bootstrap_permissions"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_broadcast_authz_version"() FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_bump_authz_version"() FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_bump_authz_version_for"(uuid[]) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_can_assign"(text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_can_assign"(text, text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_can_assign_any"(text, uuid, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_can_assign_any"(text, uuid, text, text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_can_assign_any_for"(uuid, text, uuid, text, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_can_assign_for"(uuid, text, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_has"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_has"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_has_for"(uuid, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_has_permission"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_has_permission"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_has_permission_for"(uuid, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_organization_has"(text, uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_organization_has"(text, uuid) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_organization_has_active"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_organization_has_active"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_permission_keys"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_permission_keys"() TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_permission_keys"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_permission_keys"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_role_grant_keys"(text, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_role_permissions"(text, text, uuid, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_role_permissions"(text, text, uuid, text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_subject"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_subject"() TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_subject"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_subject"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_token_current"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_token_current"() TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permdock_trusted_role_permissions"(text, text, uuid, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permdock_user_id"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_user_id"() TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_id_array"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_id_array"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_ids"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_ids"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_ids_by_permission"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_ids_by_permission"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_ids_by_permission"(text, boolean) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_ids_by_permission"(text, boolean) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_ids_by_permission_for"(uuid, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_ids_by_permission_for"(uuid, text, boolean) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_ids_for"(uuid, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_permission_keys"(uuid) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys"(uuid, text[]) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_permission_keys"(uuid, text[]) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys_active"(text[]) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_permission_keys_active"(text[]) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys_for"(uuid, uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys_for"(uuid, uuid, text[]) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_users"(text, uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION "permdock"."reachable_organization_ids_by_permission"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."reachable_organization_ids_by_permission"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."subject_for"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."subject_for"(uuid) TO "service_role";

REVOKE ALL ON FUNCTION "permdock"."subject_for"(uuid, uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."subject_for"(uuid, uuid) TO "service_role";

REVOKE ALL ON FUNCTION "public"."permdock_authz_version_for"(uuid) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_authz_version_for"(uuid) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_authz_version_for"(uuid) TO "service_role";

REVOKE ALL ON FUNCTION "public"."permdock_members_of"(text, text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_members_of"(text, text) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_members_of"(text, text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."permdock_subject_for"(uuid) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_subject_for"(uuid) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_subject_for"(uuid) TO "service_role";

REVOKE ALL ON FUNCTION "public"."permdock_subject_for"(uuid, uuid) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_subject_for"(uuid, uuid) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."permdock_subject_for"(uuid, uuid) TO "service_role";

GRANT USAGE ON SCHEMA "permdock" TO "authenticated", "service_role", "supabase_auth_admin";

GRANT SELECT ON TABLE "permdock"."permdock_authz_version" TO "supabase_auth_admin";

REVOKE ALL ON TABLE "public"."organization_members" FROM "anon";

GRANT MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE ON TABLE "public"."organization_members" TO "anon";

REVOKE ALL ON TABLE "public"."organization_members" FROM "authenticated";

GRANT MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE ON TABLE "public"."organization_members" TO "authenticated";

REVOKE ALL ON TABLE "public"."organization_members" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."organization_members" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."organization_members" TO "service_role";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."organizations" TO "anon", "authenticated";

REVOKE ALL ON TABLE "public"."organizations" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."organizations" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."organizations" TO "service_role";

REVOKE ALL ON TABLE "public"."projects" FROM "authenticated";

GRANT DELETE, INSERT, SELECT, UPDATE ON TABLE "public"."projects" TO "authenticated";

REVOKE ALL ON TABLE "public"."projects" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."projects" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."projects" TO "service_role";

GRANT SELECT ON TABLE "permdock"."permission_keys" TO "authenticated";
