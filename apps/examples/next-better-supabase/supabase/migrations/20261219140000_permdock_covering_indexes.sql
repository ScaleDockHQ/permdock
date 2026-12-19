drop index "public"."memberships_user_idx";

drop index "public"."permdock_contacts_user_id_idx";

create index permdock_cdfbcf24_idx on public.organization_memberships using btree (user_id, organization_id) include (role);

create index permdock_contacts_user_id_customer_id_idx on public.contacts using btree (user_id, customer_id);
