-- permdock:indexes v1
create index "permdock_world_members_user_id_world_id_cov_idx" on "public"."world_members" ("user_id", "world_id") include ("role");
