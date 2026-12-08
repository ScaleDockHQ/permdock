---
"permdock": minor
---

BREAKING: the Supabase hook's default budget, `supabaseMembershipsBudget`, is 384 bytes instead of 1,024. A hook generated with this release keeps 4 UUID-keyed memberships as an array and 9 in the compact form, where 1,024 kept 11 and 28, and an `attrs` object that no longer fits is left out with `memberships_truncated: true`. Set `supabase.hook.budget: 1024` to keep the old tokens. Either way, run `permdock generate --only supabaseHook` and apply the migration; a better-supabase app also runs `permdock supabase inspect --out`.

`permdock claims size --memberships 60` measured the change for an OAuth sign-in with `tokens-only` cookies, which `@supabase/ssr` splits at 3,180 characters. At 1,024 bytes the cookie is 4,243 characters, two chunks on every request. At 384 it is 3,123, one chunk, and a claim that fills the budget makes 3,163. 384 is the largest 64-byte step that stays in one chunk: 448 needs a second chunk at two roles per membership.

New names, all opt-in:

- `definePermDock(policy, { cache: { store, waitUntil, maxStaleMs } })` in `permdock/app`, `permdock/supabase` and `permdock/better-supabase` builds the version, instance and subject caches on one staleness window. `store` is the shared `VersionStore`, and `waitUntil` receives its writes. `versions`, `instances` and `subjects` passed beside it win.
- `app.seed({ subject, version, fresh })` stores the authorization version and the `subject_for` record of a bootstrap read in those caches. It seeds only when `fresh` is `true`.
- `CustomRoleSource.rolesForMany?(tenants, context)` reads the custom roles of two or more tenants in one call. `memoryCustomRoleSource` implements it, `customRoleSource` passes a reader's through, and `testCustomRoleSource(source, { tenants })` checks it against `rolesFor`.
- `permdock.grantedPermissionSets({ tenants?, scope?, reachable? })` answers `grantedPermissions()` for several tenants as `{ sets, tenants }`, with each distinct list stored once.
- `joseTokenVerifier({ memo: true })` and `jwtSubjectResolver({ memo: true })` keep verified tokens on the verifier, at most `maxAgeMs` (60,000) and never past `exp`. `purgeKeys()` and a replaced key list empty it.
- `intentFor(method)` from `permdock/server` is the kernel's default intent: `read` for `GET`, `HEAD` and `OPTIONS`, `write` for every other method.
