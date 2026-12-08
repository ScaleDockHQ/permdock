# 0095. The plain Supabase path has tested floors, a real-stack CI job and a default active tenant

- Status: accepted
- Date: 2026-12-08
- Related: [0097](./0097-official-supabase-package-policy.md)

## Context

An app on supabase-js, `@supabase/ssr` and `@supabase/server` without better-supabase had no example with a `supabase/` folder and no CI job against real Auth and PostgREST. A first run crashed in `permdock generate`, applied the seeds migration before the table it fills, and pointed `postgrestSources` at a schema PostgREST does not expose without saying so. The hook set no tenant claim unless the app wrote `app_metadata.active_<scope>`, which nothing wrote, so RLS allowed every membership while the in-process check denied with `no-tenant`. Nothing said which supabase-js, ssr and server releases the plain path works with.

## Decision

- `apps/examples/supabase` is the plain path's reference project. `database.yml` runs it on a local stack on the catalog pins and on a floor leg: generated files current, declarative drift, database types, db lint and doctor, pgTAP, and vitest suites over real Auth and PostgREST.
- The floors are `@supabase/supabase-js` 2.50.0 (the first release whose auth-js has `getClaims`), `@supabase/ssr` 0.6.1 and `@supabase/server` 1.0.0. They stay out of `permdock`'s peers, which decision 0097 keeps for packages the runtime imports; the plain Supabase getting-started page states them and the floor leg tests them. `@supabase/server` 1.0.0 imports `@supabase/supabase-js/cors`, which supabase-js ships from 2.95.0, so the floor leg runs the `@supabase/server` suite on supabase-js 2.95.0 and the rest on 2.50.0.
- The token hook names an active tenant when the user stored none: the incoming tenant claim if the user still holds it, else the first membership in hook order (`supabase.hook.defaultTenant: 'first'`, the default). `defaultTenant: false` restores the old behaviour. `setActiveTenant` from `permdock/supabase` writes the stored tenant through the admin API.
- `betterSupabase: { enabled: false }` keeps PermDock's own hook defaults in a workspace where another package depends on better-supabase.

## Consequences

- RLS and the in-process check agree on the tenant for every signed-in user. A plain app whose RLS returned rows of every organization at once now returns the active organization's rows; it sets `defaultTenant: false` to keep the old reads, and then the in-process check still needs a tenant from the query.
- A stale token after a role change is still decided differently until the refresh: RLS reads the membership table at once, and the in-process check keeps the token's roles except for `fresh` permissions. The stack suite pins that difference.
- The floor leg adds one runner job per run of `database.yml`, about two to three minutes.
- Raising a floor needs a change to the matrix leg and the getting-started page.

## Alternatives considered

- No default tenant, documentation only: every plain app would hit `no-tenant` until it wrote `app_metadata` itself, and RLS would keep disagreeing with the in-process check.
- Run the plain suite inside the better-supabase job: one stack, but a failure in either path would hide the other, and the plain project would need better-supabase installed.
- Optional peers with these floors: pnpm would warn about an older release, but decision 0097 keeps these packages in generated code only.
- A floor of supabase-js 2.95.0 for everything: simpler matrix, but it would exclude releases that work for apps not using `@supabase/server`.
