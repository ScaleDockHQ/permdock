SET local check_function_bodies = off;

CREATE OR REPLACE FUNCTION better_supabase.guard_membership()
  RETURNS TRIGGER
  LANGUAGE plpgsql
  SET search_path TO ''
  AS $function$
begin
  if not (current_user in ('anon', 'authenticated')) then
    return new;
  end if;
  if tg_op = 'INSERT' then
    raise exception 'Add members through an invitation or the organization functions' using errcode = '42501', hint = 'ORGANIZATION_MEMBER_INSERT';
  end if;
  if new."user_id" is distinct from old."user_id" or new."organization_id" is distinct from old."organization_id" then
    raise exception 'A membership keeps its user and organization' using errcode = '42501', hint = 'ORGANIZATION_MEMBER_IDENTITY';
  end if;
  if new."role" is not distinct from old."role" then
    return new;
  end if;
  perform "better_supabase"."guard_membership_role"(
    new."organization_id", new."user_id", new."role"::text,
    old."organization_id", old."role"::text
  );
  return new;
end;
$function$;

COMMENT ON TRIGGER "bsb_organization_role_guard" ON "public"."organization_memberships" IS 'better-supabase:guards("organization_id", "user_id", "role")';
