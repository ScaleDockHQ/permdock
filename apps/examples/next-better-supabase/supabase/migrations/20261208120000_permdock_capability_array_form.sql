DROP POLICY "quotes_select_anon" ON "public"."quotes";

CREATE POLICY "quotes_select_anon" ON "public"."quotes"
  FOR SELECT
  TO "anon"
  USING (("id" = any(array(select c.id::uuid from "permdock".permdock_capability_ids('quotes', 'guest', 'quotes.read') as c(id)))));
