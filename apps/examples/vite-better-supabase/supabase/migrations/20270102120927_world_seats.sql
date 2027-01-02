SET local check_function_bodies = off;

CREATE SCHEMA "app";

CREATE TABLE "app"."world_seats" (
  "world_id"   uuid                     NOT NULL,
  "map"        text                     NOT NULL,
  "user_id"    uuid                     NOT NULL,
  "live_until" timestamp with time zone NOT NULL,
  CONSTRAINT "world_seats_map_check" CHECK ((map ~ '^[a-z0-9-]{1,40}$'::text)),
  CONSTRAINT "world_seats_pkey" PRIMARY KEY (world_id, map, user_id)
);

ALTER TABLE "app"."world_seats"
  ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION app.has_live_seat (
  p_topic text
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select exists (
    select 1 from app.world_seats s
    where s.user_id = (select auth.uid())
      -- Casting the topic, not the column, keeps the index; another shape answers no row.
      and s.world_id = case
        when split_part(p_topic, ':', 2) ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        then split_part(p_topic, ':', 2)::uuid
      end
      and s.map = split_part(p_topic, ':', 3)
      and s.live_until > now()
  )
$function$;

CREATE OR REPLACE FUNCTION public.take_seat (
  p_world uuid,
  p_map   text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
begin
  if p_world is null
    or not p_world = any (array(select permdock.permitted_world_ids_by_permission('world.play'))) then
    raise exception 'not a member of this world' using errcode = '42501';
  end if;
  insert into app.world_seats (world_id, map, user_id, live_until)
  values (p_world, p_map, (select auth.uid()), now() + interval '1 minute')
  on conflict (world_id, map, user_id) do update set live_until = excluded.live_until;
end
$function$;

REVOKE ALL ON FUNCTION "public"."take_seat"(uuid, text) FROM PUBLIC, "anon";

ALTER TABLE "app"."world_seats"
  ADD CONSTRAINT "world_seats_user_id_fkey" FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

ALTER TABLE "app"."world_seats"
  ADD CONSTRAINT "world_seats_world_id_fkey" FOREIGN KEY (world_id) REFERENCES public.worlds(id) ON DELETE CASCADE;

CREATE INDEX world_seats_user_id_idx ON app.world_seats USING btree (user_id);

REVOKE ALL ON FUNCTION "app"."has_live_seat"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "app"."has_live_seat"(text) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."take_seat"(uuid, text) TO "authenticated";

REVOKE ALL ON FUNCTION "public"."take_seat"(uuid, text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."take_seat"(uuid, text) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."take_seat"(uuid, text) TO "service_role";

GRANT USAGE ON SCHEMA "app" TO "authenticated";
