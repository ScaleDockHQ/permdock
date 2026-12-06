---
"permdock": minor
---

`permdock/jwt` adds `subjectFromVercelPassport`, which verifies a Vercel Passport token from the `x-vercel-oidc-passport-token` header (or a forwarded bearer token) into a `user` principal. It requires `typ: "passport"` and your `projectId` and `environment`, maps IdP `groups` to roles through `groupRoles`, and ends sessions early through `sessionEnded(sid)`.

Breaking: `subjectFromCiOidc` drops `provider: 'vercel'`; use `subjectFromVercelOidc(token, { audience, issuer? })`, which returns the same `workload` principal without `provider` and refuses a Passport token. `CiOidcPrincipal` loses `owner` and `project`.

| Before                                                          | After                                         |
| --------------------------------------------------------------- | --------------------------------------------- |
| `subjectFromCiOidc(token, { provider: 'vercel', audience })`    | `subjectFromVercelOidc(token, { audience })`  |
| `CiOidcPrincipal` with `provider: 'vercel'`, `owner`, `project` | `VercelOidcPrincipal` with `owner`, `project` |
| `on('auth')` source `ci-oidc` for a Vercel token                | source `vercel-oidc`                          |
