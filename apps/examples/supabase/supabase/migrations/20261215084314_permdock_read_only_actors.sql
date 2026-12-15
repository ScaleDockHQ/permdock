SET local check_function_bodies = off;

CREATE OR REPLACE FUNCTION permdock.permdock_actor_may_write()
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$
  select case
    when ((select auth.jwt()) -> 'act') ->> 'kind' is null and not coalesce(((select auth.jwt()) -> 'act') ? 'session_id', false) then true
    when ((select auth.jwt()) -> 'act') ->> 'kind' = 'agent' then coalesce(((select auth.jwt()) -> 'act') -> 'read_only' = 'false'::jsonb, false)
    when coalesce(((select auth.jwt()) -> 'act') ->> 'kind', 'support') = 'support' then coalesce(((select auth.jwt()) -> 'act') ->> 'session_id', '') <> '' and coalesce(((select auth.jwt()) -> 'act') -> 'read_only' = 'false'::jsonb, false)
    when ((select auth.jwt()) -> 'act') ->> 'kind' = 'impersonation' then false
    else false
  end
$function$;

CREATE POLICY "projects_delete_read_only_actors" ON "public"."projects"
  AS RESTRICTIVE
  FOR DELETE
  TO "authenticated"
  USING (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write));

CREATE POLICY "projects_insert_read_only_actors" ON "public"."projects"
  AS RESTRICTIVE
  FOR INSERT
  TO "authenticated"
  WITH CHECK (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write));

CREATE POLICY "projects_update_read_only_actors" ON "public"."projects"
  AS RESTRICTIVE
  FOR UPDATE
  TO "authenticated"
  USING (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write))
  WITH CHECK (( SELECT permdock.permdock_actor_may_write() AS permdock_actor_may_write));

REVOKE ALL ON FUNCTION "permdock"."permdock_actor_may_write"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_actor_may_write"() TO "authenticated";
