---
"permdock": minor
---

`definePolicy` supports managing-party scopes (`manages: <root>`, `support: { kind, forbid }`) and tenant-bound support sessions (`actor.tenant`, `actor.sessionKind`, `actor.grantRef`), parsed fail-closed by `permdock/supabase` and `permdock/jwt`. `permdock/cli` adds `rls.manages` (`managed_<root>_ids`, `managed_<root>_ids_for`, `managed_<root>_rows`, `permdock_bump_authz_version_managed`), `rls.supportSessions` (`permdock_support_live`, `permdock_support_tenant`, `permdock_support_kind`, `permdock_support_allows`), additive `supabase-manifest-v2` fields, and doctor checks `PD146` and `PD147`. `permdock/better-supabase` populates `versions.bump` and lists managing scopes in `authorizationProvider.scopes` for `better-supabase@0.100.0`.
