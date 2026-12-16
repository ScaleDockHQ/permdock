-- @bsb-migration reviewed_upgrade 0.113.0
-- better-supabase upgrade: steps pg-delta can't express (renames, backfills, expression changes).
-- Review them before you apply this migration; the module files hold everything else.
-- destructive: reviewed

-- sso: version 3 to 4. A SCIM group grants the role its organization maps it to (scim_group_roles), not the role its name matches. Creates the table and turns every role a group has now into a mapping, so no member's role changes.
-- Which role a SCIM group grants, chosen by each organization
-- (update_scim_group_role). Two organizations can map a group with the same
-- name to different roles.
create table if not exists "better_supabase"."scim_group_roles" (
  "group_id" uuid primary key references "better_supabase"."scim_groups" ("id") on delete cascade,
  "tenant_id" uuid not null,
  "role" text not null check ("role" = any (array['admin', 'member']::text[])),
  "created_by" uuid references auth.users (id) on delete set null,
  "created_at" timestamptz not null default now()
);
create index if not exists "scim_group_roles_tenant_idx" on "better_supabase"."scim_group_roles" ("tenant_id");
create index if not exists "scim_group_roles_created_by_idx" on "better_supabase"."scim_group_roles" ("created_by") where "created_by" is not null;
alter table "better_supabase"."scim_group_roles" enable row level security;
revoke all on "better_supabase"."scim_group_roles" from public, anon, authenticated;
grant all on "better_supabase"."scim_group_roles" to service_role;
insert into "better_supabase"."scim_group_roles" ("group_id", "tenant_id", "role")
select x."id", x."tenant_id", x."role"::text
from "better_supabase"."scim_groups" x
where x."role"::text = any (array['admin', 'member']::text[])
on conflict ("group_id") do nothing;
do $$ begin drop function if exists "better_supabase"."scim_group_role"(text); exception when dependent_objects_still_exist then null; end $$;

