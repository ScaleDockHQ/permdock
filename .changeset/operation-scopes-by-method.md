---
"permdock": minor
---

`operationPermissions(operations, { oauthScopes })` takes default OAuth scopes per HTTP method, such as `{ GET: ["api:read"], POST: ["api:write"] }`. An entry's own `oauthScopes` replace them, a `HEAD` operation takes the `GET` scopes, and the new `OperationPermissionsOptions` type names the options.
