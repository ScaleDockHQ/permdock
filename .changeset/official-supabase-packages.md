---
"permdock": minor
---

BREAKING: `permdock init --backend supabase` and the preset builder name Supabase columns in snake_case (`org_id`, `owner_id`, `seller_id`) instead of camelCase, write one table file per resource and an `org_members` table under `supabase/schemas/public/tables/`, and configure the `supabase()` plugin with `supabase.hook.api` so `permdock generate` writes the `public.permdock_*` functions `postgrestSources` calls. A fresh Supabase project now runs `permdock collect`, `permdock generate` and `permdock doctor` without errors. Files `init` wrote before keep their names, because `init` never overwrites a file. To move an existing project, rename the columns in `policy.ts` and `data.ts` to the database's names.

BREAKING: a Supabase session outside Next.js verifies the bearer token with `verifyAuth` from `@supabase/server/core`, and a Supabase backend reads through `createAdminClient()` from the same package. The install line names `@supabase/server` next to `@supabase/supabase-js`, and `GeneratedPreset` gains `devDependencies`, `jiti` and `typescript`, which `init` prints as a second install line so the CLI can load the TypeScript files. Code that builds a `GeneratedPreset` by hand must add the field.

BREAKING: `SUPABASE_AMR` gains `oauthProvider: "oauth_provider/authorization_code"`, the method Supabase Auth writes for a token its OAuth 2.1 server issued. An exhaustive mapping over its keys needs the new key.

- `postgrestSources` treats Postgres `42883` like `PGRST202`: a dropped combined version function falls back to the two single ones instead of failing every batch.
- `REGISTERED_CLAIMS` gains `ref`, which auth-js types on the access token, so `supabase.hook.claims` refuses a claim of that name.
- PD113's fix names `supabase.auth.getClaims()` and `withClaims` from `@supabase/server` before `permdock/jwt`.
