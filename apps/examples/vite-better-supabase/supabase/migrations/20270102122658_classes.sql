SET local check_function_bodies = off;

DROP VIEW "permdock"."permission_keys";

DROP VIEW "permdock"."role_permissions";

CREATE TABLE "public"."class_pupils" (
  "class_id" uuid NOT NULL,
  "user_id"  uuid NOT NULL,
  CONSTRAINT "class_pupils_pkey" PRIMARY KEY (class_id, user_id)
);

ALTER TABLE "public"."class_pupils"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."class_pupils" FROM "anon";

CREATE TABLE "public"."class_teachers" (
  "class_id" uuid NOT NULL,
  "user_id"  uuid NOT NULL,
  "role"     text NOT NULL DEFAULT 'teacher'::text,
  CONSTRAINT "class_teachers_pkey" PRIMARY KEY (class_id, user_id),
  CONSTRAINT "class_teachers_role_check" CHECK ((role = 'teacher'::text))
);

ALTER TABLE "public"."class_teachers"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."class_teachers" FROM "anon";

CREATE TABLE "public"."classes" (
  "id"   uuid NOT NULL DEFAULT gen_random_uuid(),
  "name" text NOT NULL,
  CONSTRAINT "classes_name_check" CHECK (((char_length(name) >= 1) AND (char_length(name) <= 40))),
  CONSTRAINT "classes_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."classes"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."classes" FROM "anon";

CREATE TABLE "public"."lessons" (
  "id"       uuid    NOT NULL DEFAULT gen_random_uuid(),
  "class_id" uuid    NOT NULL,
  "title"    text    NOT NULL,
  "missions" text[]  NOT NULL,
  "is_open"  boolean NOT NULL DEFAULT false,
  CONSTRAINT "lessons_missions_check" CHECK (((cardinality(missions) >= 1) AND (cardinality(missions) <= 12))),
  CONSTRAINT "lessons_pkey" PRIMARY KEY (id),
  CONSTRAINT "lessons_title_check" CHECK (((char_length(title) >= 1) AND (char_length(title) <= 60)))
);

ALTER TABLE "public"."lessons"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."lessons" FROM "anon";

CREATE TABLE "public"."mission_results" (
  "id"          uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "world_id"    uuid                     NOT NULL,
  "mission"     text                     NOT NULL,
  "finished_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "mission_results_mission_check" CHECK ((mission ~ '^[a-z0-9-]{2,40}$'::text)),
  CONSTRAINT "mission_results_pkey" PRIMARY KEY (id),
  "user_id"     uuid                     NOT NULL DEFAULT auth.uid(),
  CONSTRAINT "mission_results_world_id_user_id_mission_key" UNIQUE (world_id, user_id, mission)
);

ALTER TABLE "public"."mission_results"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."mission_results" FROM "anon";

CREATE OR REPLACE FUNCTION app.mission_open (
  p_mission text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce(bool_or(p_mission = any (l.missions)), true)
  from public.class_pupils p
  join public.lessons l on l.class_id = p.class_id and l.is_open
  where p.user_id = (select auth.uid())
$function$;

CREATE OR REPLACE FUNCTION app.my_class_ids()
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select p.class_id from public.class_pupils p where p.user_id = (select auth.uid())
$function$;

CREATE OR REPLACE FUNCTION app.my_pupil_ids()
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select p.user_id
  from public.class_teachers t
  join public.class_pupils p on p.class_id = t.class_id
  where t.user_id = (select auth.uid())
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
    from unnest(array['class.read', 'lesson.create', 'lesson.read', 'lesson.update', 'progress.create', 'progress.read', 'world.delete', 'world.invite', 'world.kick', 'world.play', 'world.update']::text[]) with ordinality as k(key, n)
  ),
  pdk_t(id) as (
    select t.id from "permdock".member_world_ids() as t(id)
    where p_tenant is null or t.id::text = p_tenant
  ),
  pdk_p(n) as (
    select k.n from "permdock".permitted_world_permission_keys(null::uuid) h(key) join pdk_k k on k.key = h.key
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
      from generate_series(0, 1) g(i)
      left join (
        select x.n / 8 as i, sum(1 << (x.n % 8)) as v from (select k.n from "permdock".permitted_world_permission_keys(t.id) h(key) join pdk_k k on k.key = h.key) x(n) group by 1
      ) b on b.i = g.i))
      from pdk_t t
    ), '{}'::jsonb),
    'platform', case when exists (select 1 from pdk_p) then (select translate(encode(coalesce(decode(string_agg(lpad(to_hex(coalesce(b.v, 0)), 2, '0'), '' order by g.i), 'hex'), ''::bytea), 'base64'), '+/=' || chr(10), '-_')
      from generate_series(0, 1) g(i)
      left join (
        select x.n / 8 as i, sum(1 << (x.n % 8)) as v from (select p.n from pdk_p p) x(n) group by 1
      ) b on b.i = g.i) end
  ))
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_permission_keys()
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$
  select k.permission from unnest(array['class.read', 'lesson.create', 'lesson.read', 'lesson.update', 'progress.create', 'progress.read', 'world.delete', 'world.invite', 'world.kick', 'world.play', 'world.update']::text[]) k(permission) order by 1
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
    and rp.permission = any(array['class.read', 'lesson.create', 'lesson.read', 'lesson.update', 'progress.create', 'progress.read', 'world.delete', 'world.invite', 'world.kick', 'world.play', 'world.update']::text[])
  order by 1
$function$;

CREATE OR REPLACE FUNCTION permdock.permdock_role_keys (
  p_scope text,
  p_role  text
)
  RETURNS jsonb
  LANGUAGE sql
  IMMUTABLE
  PARALLEL SAFE
  SET search_path TO ''
  AS $function$
  select '{"world":{"helper":["progress.create","world.invite","world.kick","world.play","world.update"],"owner":["progress.create","world.delete","world.invite","world.kick","world.play","world.update"],"player":["progress.create","world.play"]}}'::jsonb -> p_scope -> p_role
$function$;

CREATE OR REPLACE FUNCTION permdock.reachable_world_ids_by_permission (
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
  select r.id from "permdock".permitted_world_ids_by_permission(p_permission, true) r(id)
  union
  select m.id from "permdock".member_world_ids() m(id)
  where (p_permission = 'lesson.read' and (true))
    or (p_permission = 'progress.read' and (true))
$function$;

ALTER TABLE "public"."class_pupils"
  ADD CONSTRAINT "class_pupils_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

ALTER TABLE "public"."class_teachers"
  ADD CONSTRAINT "class_teachers_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

ALTER TABLE "public"."class_pupils"
  ADD CONSTRAINT "class_pupils_class_id_fkey" FOREIGN KEY (class_id) REFERENCES public.classes(id) ON DELETE CASCADE;

ALTER TABLE "public"."class_teachers"
  ADD CONSTRAINT "class_teachers_class_id_fkey" FOREIGN KEY (class_id) REFERENCES public.classes(id) ON DELETE CASCADE;

ALTER TABLE "public"."lessons"
  ADD CONSTRAINT "lessons_class_id_fkey" FOREIGN KEY (class_id) REFERENCES public.classes(id) ON DELETE CASCADE;

ALTER TABLE "public"."mission_results"
  ADD CONSTRAINT "mission_results_world_id_fkey" FOREIGN KEY (world_id) REFERENCES public.worlds(id) ON DELETE CASCADE;

CREATE VIEW "permdock"."permission_keys" WITH (security_invoker=true) AS  SELECT v.permission,
    v.scope,
    v.effect,
    v.grant_key,
    v.conditioned,
    false AS assured,
    NULL::text[] AS acr,
    NULL::text[] AS amr,
    NULL::integer AS max_age
   FROM ( VALUES ('progress.create'::text,'world'::text,'allow'::text,'progress.create'::text,true)) v(permission, scope, effect, grant_key, conditioned)
UNION ALL
 SELECT u.permission,
    'world'::text AS scope,
    'allow'::text AS effect,
    u.permission AS grant_key,
    false AS conditioned,
    false AS assured,
    NULL::text[] AS acr,
    NULL::text[] AS amr,
    NULL::integer AS max_age
   FROM unnest(ARRAY['world.delete'::text, 'world.invite'::text, 'world.kick'::text, 'world.play'::text, 'world.update'::text]) u(permission);

CREATE VIEW "permdock"."role_permissions" WITH (security_invoker=true) AS  SELECT role,
    permission,
    grant_key,
    scope,
    effect
   FROM ( VALUES ('owner'::text,'world.play'::text,'world.play'::text,'world'::text,'allow'::text), ('owner'::text,'world.update'::text,'world.update'::text,'world'::text,'allow'::text), ('owner'::text,'world.invite'::text,'world.invite'::text,'world'::text,'allow'::text), ('owner'::text,'world.kick'::text,'world.kick'::text,'world'::text,'allow'::text), ('owner'::text,'world.delete'::text,'world.delete'::text,'world'::text,'allow'::text), ('owner'::text,'progress.create'::text,'progress.create'::text,'world'::text,'allow'::text), ('helper'::text,'world.play'::text,'world.play'::text,'world'::text,'allow'::text), ('helper'::text,'world.update'::text,'world.update'::text,'world'::text,'allow'::text), ('helper'::text,'world.invite'::text,'world.invite'::text,'world'::text,'allow'::text), ('helper'::text,'world.kick'::text,'world.kick'::text,'world'::text,'allow'::text), ('helper'::text,'progress.create'::text,'progress.create'::text,'world'::text,'allow'::text), ('player'::text,'world.play'::text,'world.play'::text,'world'::text,'allow'::text), ('player'::text,'progress.create'::text,'progress.create'::text,'world'::text,'allow'::text)) v(role, permission, grant_key, scope, effect);

CREATE INDEX class_pupils_user_id_idx ON public.class_pupils USING btree (user_id);

CREATE INDEX class_teachers_user_id_idx ON public.class_teachers USING btree (user_id);

CREATE INDEX lessons_class_id_idx ON public.lessons USING btree (class_id);

CREATE UNIQUE INDEX lessons_one_open ON public.lessons USING btree (class_id)
  WHERE is_open;

CREATE POLICY "class_pupils_read" ON "public"."class_pupils"
  FOR SELECT
  TO "authenticated"
  USING (((user_id = ( SELECT auth.uid() AS uid)) OR (class_id IN ( SELECT t.class_id
   FROM public.class_teachers t
  WHERE (t.user_id = ( SELECT auth.uid() AS uid))))));

CREATE POLICY "class_teachers_read" ON "public"."class_teachers"
  FOR SELECT
  TO "authenticated"
  USING ((user_id = ( SELECT auth.uid() AS uid)));

CREATE POLICY "classes_select" ON "public"."classes"
  FOR SELECT
  TO "authenticated"
  USING ((id = ANY (ARRAY( SELECT m.class_id
   FROM public.class_teachers m
  WHERE ((m.user_id = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND (m.role = ANY ('{teacher}'::text[])))))));

CREATE POLICY "lessons_insert_read_only_actors" ON "public"."lessons"
  AS RESTRICTIVE
  FOR INSERT
  TO "authenticated"
  WITH CHECK (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write));

CREATE POLICY "lessons_insert" ON "public"."lessons"
  FOR INSERT
  TO "authenticated"
  WITH CHECK ((class_id = ANY (ARRAY( SELECT m.class_id
   FROM public.class_teachers m
  WHERE ((m.user_id = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND (m.role = ANY ('{teacher}'::text[])))))));

CREATE POLICY "lessons_select" ON "public"."lessons"
  FOR SELECT
  TO "authenticated"
  USING (((class_id = ANY (ARRAY( SELECT m.class_id
   FROM public.class_teachers m
  WHERE ((m.user_id = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND (m.role = ANY ('{teacher}'::text[])))))) OR
    (class_id = ANY (ARRAY( SELECT app.my_class_ids() AS my_class_ids)))));

CREATE POLICY "lessons_update_read_only_actors" ON "public"."lessons"
  AS RESTRICTIVE
  FOR UPDATE
  TO "authenticated"
  USING (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write))
  WITH CHECK (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write));

CREATE POLICY "lessons_update" ON "public"."lessons"
  FOR UPDATE
  TO "authenticated"
  USING ((class_id = ANY (ARRAY( SELECT m.class_id
   FROM public.class_teachers m
  WHERE ((m.user_id = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND (m.role = ANY ('{teacher}'::text[])))))))
  WITH CHECK ((class_id = ANY (ARRAY( SELECT m.class_id
   FROM public.class_teachers m
  WHERE ((m.user_id = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND (m.role = ANY ('{teacher}'::text[])))))));

CREATE POLICY "mission_results_in_open_lesson" ON "public"."mission_results"
  AS RESTRICTIVE
  FOR INSERT
  TO "authenticated"
  WITH CHECK (( SELECT app.mission_open(mission_results.mission) AS mission_open));

CREATE POLICY "mission_results_insert_read_only_actors" ON "public"."mission_results"
  AS RESTRICTIVE
  FOR INSERT
  TO "authenticated"
  WITH CHECK (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write));

REVOKE ALL ON FUNCTION "app"."mission_open"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "app"."mission_open"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "app"."my_class_ids"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "app"."my_class_ids"() TO "authenticated";

REVOKE ALL ON FUNCTION "app"."my_pupil_ids"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "app"."my_pupil_ids"() TO "authenticated";

REVOKE ALL ON TABLE "public"."class_pupils" FROM "authenticated";

GRANT SELECT ON TABLE "public"."class_pupils" TO "authenticated";

REVOKE ALL ON TABLE "public"."class_pupils" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."class_pupils" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."class_pupils" TO "service_role";

REVOKE ALL ON TABLE "public"."class_teachers" FROM "authenticated";

GRANT SELECT ON TABLE "public"."class_teachers" TO "authenticated";

REVOKE ALL ON TABLE "public"."class_teachers" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."class_teachers" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."class_teachers" TO "service_role";

REVOKE ALL ON TABLE "public"."classes" FROM "authenticated";

GRANT SELECT ON TABLE "public"."classes" TO "authenticated";

REVOKE ALL ON TABLE "public"."classes" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."classes" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."classes" TO "service_role";

REVOKE ALL ON TABLE "public"."lessons" FROM "authenticated";

GRANT INSERT, SELECT, UPDATE ON TABLE "public"."lessons" TO "authenticated";

REVOKE ALL ON TABLE "public"."lessons" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."lessons" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."lessons" TO "service_role";

REVOKE ALL ON TABLE "public"."mission_results" FROM "authenticated";

GRANT INSERT, SELECT ON TABLE "public"."mission_results" TO "authenticated";

REVOKE ALL ON TABLE "public"."mission_results" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."mission_results" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."mission_results" TO "service_role";

GRANT SELECT ON TABLE "permdock"."permission_keys" TO "authenticated";

ALTER TABLE "public"."mission_results"
  ADD CONSTRAINT "mission_results_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

CREATE INDEX mission_results_user_id_idx ON public.mission_results USING btree (user_id);

CREATE POLICY "mission_results_insert" ON "public"."mission_results"
  FOR INSERT
  TO "authenticated"
  WITH
    CHECK
    (((world_id = ANY (ARRAY( SELECT permdock.permitted_world_ids('progress.create'::text) AS permitted_world_ids))) AND (user_id = ( SELECT permdock.permdock_user_id() AS
    permdock_user_id))));

CREATE POLICY "mission_results_select" ON "public"."mission_results"
  FOR SELECT
  TO "authenticated"
  USING (((user_id = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) OR (user_id = ANY (ARRAY( SELECT app.my_pupil_ids() AS my_pupil_ids)))));
