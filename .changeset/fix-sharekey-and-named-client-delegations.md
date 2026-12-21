---
"permdock": minor
---

`permdock/better-supabase`'s `authorizationHooks.shareKey` now answers for tokens with `memberships_truncated: true` when a live `MembershipSource` loaded the caller's memberships without error, while still failing closed for claims-only truncated tokens, stale `authz_ver` versions, throwing sources and other truncation flags.

`rls.tokenScopes` adds `clientNames` (the record form of `ClientNames`) so `permdock generate --only rls` compiles policy delegations targeting `{ kind: 'oauth-client', client }` into `permdock_token_delegation_map()` with the same fail-closed ambiguity handling as `clientNameOf`.
