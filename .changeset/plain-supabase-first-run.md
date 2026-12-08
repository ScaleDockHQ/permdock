---
"permdock": minor
---

BREAKING: the Supabase token hook names an active tenant when the user stored none: the tenant of the incoming token while the user still holds it, else the user's first membership (`supabase.hook.defaultTenant: "first"`, the default). RLS and the in-process check then agree on one tenant. RLS used to return the rows of every organization a user without a stored tenant belonged to; it now returns the active organization's rows. Migration: run `permdock generate` and apply the hook migration. To keep the old reads, set `supabase.hook.defaultTenant: false`; the in-process check then still needs the tenant from the query.

The plain Supabase path, on supabase-js, `@supabase/ssr` and `@supabase/server` without better-supabase:

- `setActiveTenant(admin, { user, tenant })` from `permdock/supabase` stores the active tenant in `app_metadata`, where the hook reads it. Refresh the user's session afterwards.
- A read of `postgrestSources` or `definePermDock({ client })` that fails reports why: `PGRST106` names `supabase.hook.api`, and `onSourceCall` receives the error. Doctor PD159 reports a PostgREST source pointed at a schema the project does not expose.
- `permdock generate` no longer fails with `ENOENT` on a fresh run that writes the hook through both the `supabase()` plugin and `rls.split`, writes the manifest after the policies of the same run, holds the first seeds migration until a migration creates `permdock.role_permissions`, and prints the hook config block as JSON for `config.json` and `config.jsonc`.
- `betterSupabase: { enabled: false }` keeps PermDock's own hook defaults in a workspace where another package depends on better-supabase.
- CI tests the plain path on `@supabase/supabase-js` 2.50.0, `@supabase/ssr` 0.6.1 and `@supabase/server` 1.0.0, the floors the new page names. `@supabase/server` needs supabase-js 2.95.0.
- The new getting-started page, Plain Supabase, walks one tested project from the first table to RLS, the hook and server guards.
