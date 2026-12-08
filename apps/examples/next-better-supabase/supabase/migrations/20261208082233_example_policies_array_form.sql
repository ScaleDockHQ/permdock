DROP POLICY "organization_memberships_read" ON "public"."organization_memberships";

DROP POLICY "quote_overviews_select" ON "public"."quote_overviews";

DROP POLICY "roles_read_members" ON "public"."roles";

CREATE POLICY "organization_memberships_read" ON "public"."organization_memberships"
  FOR SELECT
  TO "authenticated"
  USING (((user_id = ( SELECT auth.uid() AS uid)) OR (organization_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids)))));

CREATE POLICY "quote_overviews_select" ON "public"."quote_overviews"
  FOR SELECT
  TO "authenticated"
  USING ((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids_by_permission('quotes.list'::text) AS permitted_organization_ids_by_permission))));

CREATE POLICY "roles_read_members" ON "public"."roles"
  FOR SELECT
  TO "authenticated"
  USING ((organization_id = ANY (ARRAY( SELECT permdock.member_organization_ids() AS member_organization_ids))));
