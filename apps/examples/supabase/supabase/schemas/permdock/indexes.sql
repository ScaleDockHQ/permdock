-- permdock:indexes v1
create index "permdock_organization_members_user_id_organization_id_cov_idx" on "public"."organization_members" ("user_id", "organization_id") include ("role");
