SET local check_function_bodies = off;

CREATE TABLE "public"."world_join_links" (
  "id"         uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "world_id"   uuid                     NOT NULL,
  "role"       text                     NOT NULL,
  "token_hash" bytea                    NOT NULL,
  "max_uses"   integer                  NOT NULL DEFAULT 1,
  "uses"       integer                  NOT NULL DEFAULT 0,
  "expires_at" timestamp with time zone NOT NULL DEFAULT (now() + '7 days'::interval),
  "revoked_at" timestamp with time zone,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "world_join_links_check" CHECK (((uses >= 0) AND (uses <= max_uses))),
  CONSTRAINT "world_join_links_max_uses_check" CHECK (((max_uses >= 1) AND (max_uses <= 100))),
  CONSTRAINT "world_join_links_pkey" PRIMARY KEY (id),
  CONSTRAINT "world_join_links_role_check" CHECK ((role = ANY (ARRAY['owner'::text, 'helper'::text, 'player'::text]))),
  CONSTRAINT "world_join_links_token_hash_check" CHECK ((octet_length(token_hash) = 32)),
  CONSTRAINT "world_join_links_token_hash_key" UNIQUE (token_hash),
  "created_by" uuid                     NOT NULL DEFAULT auth.uid()
);

ALTER TABLE "public"."world_join_links"
  ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "public"."world_join_links" FROM "anon";

REVOKE ALL ON TABLE "public"."world_join_links" FROM "authenticated";

CREATE OR REPLACE FUNCTION permdock.permdock_assignment_world_join_links()
  RETURNS TRIGGER
  LANGUAGE plpgsql
  SET search_path TO ''
  AS $function$
declare
  v_role text;
begin
  if not (current_user::text = any(array['anon', 'anonymous', 'authenticated'])) then
    return coalesce(new, old);
  end if;
  if tg_op in ('UPDATE', 'DELETE') then
    foreach v_role in array array[old."role"::text]::text[] loop
      if v_role is not null and not coalesce("permdock".permdock_can_assign(v_role, old."world_id"::text), false) then
        raise exception using
          errcode = '42501',
          hint = 'not-assignable-by',
          message = 'permdock: the caller may not assign ' || v_role || ' in ' || coalesce(old."world_id"::text, 'null');
      end if;
    end loop;
  end if;
  if tg_op in ('INSERT', 'UPDATE') then
    foreach v_role in array array[new."role"::text]::text[] loop
      if v_role is not null and not coalesce("permdock".permdock_can_assign(v_role, new."world_id"::text), false) then
        raise exception using
          errcode = '42501',
          hint = 'not-assignable-by',
          message = 'permdock: the caller may not assign ' || v_role || ' in ' || coalesce(new."world_id"::text, 'null');
      end if;
    end loop;
  end if;
  return coalesce(new, old);
end;
$function$;

CREATE OR REPLACE FUNCTION public.accept_join_link (
  p_token text
)
  RETURNS uuid
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  me uuid := (select auth.uid());
  link public.world_join_links%rowtype;
begin
  if me is null then
    raise exception 'sign in first' using errcode = '42501';
  end if;
  -- The lock makes two people wait for each other on the last use.
  select * into link from public.world_join_links l
  where l.token_hash = sha256(convert_to(p_token, 'UTF8'))
  for update;
  if link.id is null
    or link.revoked_at is not null
    or link.expires_at <= now()
    or link.role = 'owner'
    or not permdock.permdock_can_assign_any_for(
      link.created_by, link.role, link.world_id, 'world', link.world_id::text
    ) then
    -- One answer for every reason, so a caller learns nothing about a link.
    raise exception 'this link does not work' using errcode = '22023';
  end if;
  -- A member keeps the role they hold and uses nothing up, also on a link that is full.
  if exists (
    select 1 from public.world_members m where m.world_id = link.world_id and m.user_id = me
  ) then
    return link.world_id;
  end if;
  if link.uses >= link.max_uses then
    raise exception 'this link does not work' using errcode = '22023';
  end if;
  insert into public.world_members (world_id, user_id, role)
  values (link.world_id, me, link.role)
  on conflict (world_id, user_id) do nothing;
  if found then
    update public.world_join_links l set uses = l.uses + 1 where l.id = link.id;
  end if;
  return link.world_id;
end
$function$;

REVOKE ALL ON FUNCTION "public"."accept_join_link"(text) FROM PUBLIC, "anon";

CREATE OR REPLACE FUNCTION public.create_join_link (
  p_world    uuid,
  p_role     text,
  p_max_uses integer DEFAULT 1
)
  RETURNS text
  LANGUAGE plpgsql
  SET search_path TO ''
  AS $function$
declare
  token text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  insert into public.world_join_links (world_id, role, token_hash, max_uses)
  values (p_world, p_role, sha256(convert_to(token, 'UTF8')), p_max_uses);
  return token;
end
$function$;

REVOKE ALL ON FUNCTION "public"."create_join_link"(uuid, text, integer) FROM PUBLIC, "anon";

ALTER TABLE "public"."world_join_links"
  ADD CONSTRAINT "world_join_links_world_id_fkey" FOREIGN KEY (world_id) REFERENCES public.worlds(id) ON DELETE CASCADE;

CREATE INDEX world_join_links_world_id_idx ON public.world_join_links USING btree (world_id);

CREATE TRIGGER permdock_assignment
  BEFORE INSERT OR DELETE OR UPDATE ON public.world_join_links
  FOR EACH ROW
  EXECUTE FUNCTION permdock.permdock_assignment_world_join_links();

CREATE POLICY "world_join_links_read" ON "public"."world_join_links"
  FOR SELECT
  TO "authenticated"
  USING ((world_id = ANY (ARRAY( SELECT permdock.permitted_world_ids_by_permission('world.invite'::text) AS permitted_world_ids_by_permission))));

CREATE POLICY "world_join_links_revoke" ON "public"."world_join_links"
  FOR UPDATE
  TO "authenticated"
  USING ((world_id = ANY (ARRAY( SELECT permdock.permitted_world_ids_by_permission('world.invite'::text) AS permitted_world_ids_by_permission))))
  WITH CHECK (((revoked_at IS
    NOT NULL) AND (world_id = ANY (ARRAY( SELECT permdock.permitted_world_ids_by_permission('world.invite'::text) AS permitted_world_ids_by_permission)))));

REVOKE ALL ON FUNCTION "permdock"."permdock_assignment_world_join_links"() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "public"."accept_join_link"(text) TO "authenticated";

REVOKE ALL ON FUNCTION "public"."accept_join_link"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."accept_join_link"(text) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."accept_join_link"(text) TO "service_role";

GRANT EXECUTE ON FUNCTION "public"."create_join_link"(uuid, text, integer) TO "authenticated";

REVOKE ALL ON FUNCTION "public"."create_join_link"(uuid, text, integer) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."create_join_link"(uuid, text, integer) TO "postgres";

GRANT EXECUTE ON FUNCTION "public"."create_join_link"(uuid, text, integer) TO "service_role";

REVOKE ALL ("created_at") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT SELECT ("created_at") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("expires_at") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT INSERT ("expires_at"), SELECT ("expires_at") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("id") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT SELECT ("id") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("max_uses") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT INSERT ("max_uses"), SELECT ("max_uses") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("revoked_at") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT SELECT ("revoked_at"), UPDATE ("revoked_at") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("role") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT INSERT ("role"), SELECT ("role") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("token_hash") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT INSERT ("token_hash") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("uses") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT SELECT ("uses") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ("world_id") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT INSERT ("world_id"), SELECT ("world_id") ON TABLE "public"."world_join_links" TO "authenticated";

REVOKE ALL ON TABLE "public"."world_join_links" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."world_join_links" TO "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."world_join_links" TO "service_role";

ALTER TABLE "public"."world_join_links"
  ADD CONSTRAINT "world_join_links_created_by_fkey" FOREIGN KEY (created_by) REFERENCES auth.users(id) ON DELETE CASCADE;

CREATE INDEX world_join_links_created_by_idx ON public.world_join_links USING btree (created_by);

CREATE POLICY "world_join_links_create" ON "public"."world_join_links"
  FOR INSERT
  TO "authenticated"
  WITH
    CHECK
    (((created_by = ( SELECT auth.uid() AS uid)) AND (world_id = ANY (ARRAY( SELECT permdock.permitted_world_ids_by_permission('world.invite'::text) AS
    permitted_world_ids_by_permission)))));

REVOKE ALL ("created_by") ON TABLE "public"."world_join_links" FROM "authenticated";

GRANT SELECT ("created_by") ON TABLE "public"."world_join_links" TO "authenticated";
