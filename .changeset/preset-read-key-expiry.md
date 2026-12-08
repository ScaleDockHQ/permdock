---
"permdock": patch
---

`permdock init --feature api-keys` writes a `decideReadKey(permdock, id, expiresAt)` that passes the expiry to `decideCredential`. The earlier `decideReadKey(permdock, id)` asked for a key with no expiry, which the default credential settings refuse with `credential-policy` (`rule: 'no-expiry'`).
