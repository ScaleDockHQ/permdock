---
"permdock": minor
---

`delegationRequest(needs)` in `permdock/jwt` builds the request an agent sends to its authorization server from permission references: the RFC 8693 token exchange body with `actor_token` and `requested_token_type`, RFC 9396 `authorization_details`, and a GNAP `access` array. A need can name one resource, and is then never sent as a scope; a need with an empty or missing `id` throws. PermDock sends and mints nothing.
