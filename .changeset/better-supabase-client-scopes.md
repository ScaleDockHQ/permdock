---
"permdock": minor
---

`authorizationProvider` from `permdock/better-supabase` sends `delegation.clients`, the `rls.tokenScopes.clients` map with `'*'` expanded to the catalog's `oauthScopes`, so better-supabase's `cap_allows` honours the same client scopes as `permdock_token_scope_allows`. `permdock supabase inspect` writes the configured map to the manifest as `rls.tokenScopeClients`; enforcement in better-supabase needs its release with `delegation.clients`.
