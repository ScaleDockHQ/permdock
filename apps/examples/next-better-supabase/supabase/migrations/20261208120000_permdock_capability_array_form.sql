DROP POLICY "quotes_select_anon" ON "public"."quotes";

CREATE POLICY "quotes_select_anon" ON "public"."quotes"
  FOR SELECT
  TO "anon"
  USING ((id = ANY (ARRAY( SELECT (permdock.permdock_capability_ids('quotes'::text, 'guest'::text, 'quotes.read'::text))::uuid AS permdock_capability_ids))));
