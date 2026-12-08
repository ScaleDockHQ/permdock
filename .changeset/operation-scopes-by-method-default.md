---
"permdock": minor
---

An `operationPermissions` entry for a route that checks no permission may now leave out `oauthScopes`, written as `{}` or `{ operationId }`, and takes the scopes the `oauthScopes` option sets for its method. A map of such routes with `{ GET: ["api:read"], POST: ["api:write"], PUT: ["api:write"], PATCH: ["api:write"], DELETE: ["api:write"] }` lists scopes only on the operations that break the read and write rule. An entry whose method has no scopes in the option still throws, now naming the method. Maps that do not set the option behave as before.
