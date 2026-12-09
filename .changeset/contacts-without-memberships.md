---
"permdock": minor
---

`rls.contacts.table` (with `user`, default `user_id`) names the users who are contacts, for portals where a contact reaches rows through `authenticated()` or a relation and holds no membership row. The Supabase token hook writes `principal_kind: 'contact'` for them, `subjectFromSupabase` maps the claim to a `kind: 'contact'` principal, and each table and write command the generated policies grant gets a restrictive `<table>_<command>_contacts` policy that lets a contact write only through a read-only permission or a role whose `for` lists `contact`. The policies call `permdock_is_contact()`, which reads the table in `database` mode and the claim in `jwt` mode. The claims schema, the manifest helper list, `rls verify` fixtures and `testRlsParity` subjects carry the kind.

Nothing changes until you set `rls.contacts.table`. When you do, rerun `permdock generate` and apply the hook, helpers and policies together. In `jwt` mode a token issued before the hook wrote the claim still writes as a user until it is refreshed; the change to the contacts table bumps `authz_ver`, so a `fresh` check sees it at once.
