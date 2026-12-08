# `@permdock/example-supabase`

PermDock on a plain Supabase project: `@supabase/supabase-js`, `@supabase/ssr` and `@supabase/server`, without better-supabase. It is the project the [plain Supabase getting-started page](../../docs/content/docs/getting-started/supabase.mdx) builds, and CI runs it against a real local stack.

- `supabase/schemas/public/tables/tenancy.sql`: organizations, members with a role, and one tenant table, `projects`.
- `permdock.config.ts`: the RLS helpers, policies and seeds, and the custom access token hook with its wrappers in `public`.
- `supabase/config.jsonc`: the hook enabled and a 15-minute `jwt_expiry`.
- `src/permdock.ts`: `definePermDock` with the same `api` as the hook.
- `src/rename-project.ts`: a `@supabase/server` handler that checks with PermDock and writes through RLS.
- `supabase/tests/permdock_rls.test.sql`: pgTAP over the generated policies.
- `tests/stack/`: real Auth and PostgREST. A member is allowed and a non-member refused, a role change shows after the refresh, `setActiveTenant` switches the tenant, a user past the claim budget still reaches its organizations, and a source pointed at an unexposed schema reports PD159.

```sh
pnpm supabase:start
pnpm gen:check
pnpm supabase:test
pnpm test:stack
pnpm supabase:stop
```

After a change to `src/` or `supabase/schemas/public/tables/`, run `pnpm gen`, then `pnpm supabase:diff <name>` to write the migration, then `pnpm gen` again for the seeds migration.
