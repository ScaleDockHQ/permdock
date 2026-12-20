---
"permdock": minor
---

`rls.tokenScopes` now counts only the scopes an OAuth `client_id` may use, set with the new `rls.tokenScopes.clients` option; `'*'` covers unlisted clients and defaults to the policy's `oauthScopes`. This changes a default: a client token's per-permission scopes such as `user:manage` reach nothing in Postgres until you list the client, for example `clients: { "my-cli": true }`.
