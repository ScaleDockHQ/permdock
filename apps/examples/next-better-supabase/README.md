# `@permdock/example-next-better-supabase`

PermDock with [better-supabase](https://www.npmjs.com/package/better-supabase) on Next.js 16.5 with Cache Components, Partial Prefetching and instant navigation, in the shape of a large multi-tenant app: `/[locale]/[orgSlug]/...` routes, staff roles per organization in `organization_memberships`, and customer-portal contacts through `contacts.user_id`.

The example runs on better-supabase 0.111.0. Its `memberships` block runs over the app's `public.organization_memberships` table, which PermDock reads with `blockMembershipSource`.

The portal layout keeps `endpoint={false}`. Staff routes use the factory in `src/permdock/server.ts`. Postgres RLS decides which rows come back. The app also mounts MCP, AuthZEN, SCIM, SSF, approvals, access reviews, an agent route and `/api/v1/quotes`.

```bash
pnpm --filter @permdock/example-next-better-supabase serve
```

`serve` starts the native Supabase stack (`supabase start --runtime native`), resets the database, generates an ES256 signing key, then runs `next build` and `next start` on `http://127.0.0.1:3489/en`. It does not use Docker. `pnpm test:integration` still does.

Cached reads wait `DEMO_LATENCY_MS` (default 3 s) so a prefetched render stands out from a cold one. Set it to `0` to turn the delay off. Measurements do.

Sign in as:

- **Olivia**, owner of Acme and member of Globex: Staff and Quotes in Acme, only Staff in Globex.
- **Mason**, member of Acme: Staff only; the quotes page shows its fallback.
- **Carla**, contact of the Initech customer: `/en/portal/acme/quotes` lists only Initech's quote.

Where things live:

- `src/policy.ts` and `src/sources.ts`: the policy and the membership sources the token hook and the SQL helpers share.
- `supabase/config.jsonc`: the local stack (`experimental.stack.enabled`, Supabase CLI 3.6.0), pg-delta (`experimental.pgdelta`) and the token hook in the private `permdock` schema, which `api.schemas` leaves out. The file sets no ports. Each worktree gets its own project on ports the CLI picks, and `pnpm supabase:start` runs it on the native runtime without Docker (macOS 14 or later on Apple silicon, Linux with glibc 2.35 or later). Read its URLs and keys from `supabase status --output-format json`.
- `supabase/schemas`: the source of truth, in pg-delta's per-schema layout. `public/tables` holds the app tables with `created_at` and `updated_at`, money as `amount_minor` plus `currency`, and the better-supabase `updated-at` and `audit` triggers. `permdock/` and `public/policies/permdock.sql` come from `permdock generate --only rls` with `split` set on the `rls()` plugin, and the `900_better_supabase_*.sql` files come from `better-supabase upgrade`.
- `supabase/migrations`: the baseline from `pnpm supabase:diff baseline` (`supabase db schema declarative sync`), the `role_permissions` seeds that `rls({ seeds: { out: 'supabase/migrations/' } })` writes as a new migration when they change, and the `audited_tables` rows. Never edit the schema in Studio or with `psql`: the diff does not see those changes. For a change `permdock generate` does not own, run `supabase migration new <name>` and write the SQL there, or `supabase db pull` to record a change made in a local database; never name a migration file by hand.
- `supabase/tests`: pgTAP over the seeded tenants; `pnpm supabase:start`, then `pnpm supabase:test`. `pnpm supabase:check` runs `supabase db lint`, the advisors, `permdock doctor` and `better-supabase doctor --fail-on warning` against the same stack; `permdock rls verify --local` reads the stack's database URL from `supabase status`, and `scripts/stack-db-url.ts` hands it to `better-supabase doctor`, which has no `--local`.
- `permdock.manifest.json`: what the hook and helpers expect, from `permdock supabase inspect --out`; `pnpm gen` writes it, `pnpm gen:check` and `pnpm run doctor` fail on drift.
- `src/lib/supabase/index.ts`: the `betterSupabase` definition; sessions validated with `supabaseClaims().extend(...)`.
- `src/lib/supabase/server.ts`: `import 'server-only'`, then `bsb = createNext(betterSupabase, ...)` with direct Postgres, an inline JWKS and explicit issuer and audience.
- `src/lib/share.ts` and `src/app/[locale]/share/[token]/page.tsx`: the guest quote page over a better-supabase share link (`subjectFromShareLink`, `exchangeCapability`); the seeded link is `/en/share/acme-initech-rollout`.
- `src/permdock/server.ts`: `createPermDock` from `permdock/next` with `endpoint: false`; its `subject` reads `bsb.cached()`, and the layouts render its `PermDockProvider` with `snapshot`.
- `src/features/quote/quote-queries.ts`: the RLS read (`'use cache: private'` over `bsb.cached({ tags })`), tagged `snapshotTag(sub)`. `src/features/quote/quote-overview.ts` fills `public.quotes_overview_payload` with `share: "tenant"`. `src/proxy.ts` refreshes the session and sets `x-permdock-org`.
- `src/app/api/sign-in/route.ts` and the home page form call `bsb.signInWithPassword`. Supabase Auth runs the access-token hook, signs the session and sets the cookie. The password is `local-demo`, set in `supabase/seed.sql`.
- `src/lib/supabase/generated-schema.ts` (the server's schema), `generated.ts` (`clientSchema`), the `tables/` and `blocks/` modules and the `generated.*` metadata: `pnpm gen` regenerates them from the migrations; `pnpm gen:check` fails on drift.

## What each page demonstrates

The example runs on Next.js 16.5 with the React Compiler, TypeScript 7, better-supabase 0.111.0 and permdock 0.48.

| Feature                                                                                        | Where to look                                                                                                                                                                                                                                           |
| ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cache Components, `"use cache: private"` with tags, `updateTag` after a write                  | `/en/acme/quotes` (`src/features/quote/quote-queries.ts`, `quote-actions.ts`)                                                                                                                                                                           |
| Partial Prerendering shells, `loading.tsx` skeletons, `partialPrefetching`, instant navigation | Every staff and portal route; `src/app/[locale]/loading.tsx` and the `tests/instant` specs                                                                                                                                                              |
| `authInterrupts`                                                                               | `forbidden.tsx` for a missing role; `unauthorized.tsx` for a signed-out caller or a missing step-up                                                                                                                                                     |
| `experimental.useOffline`                                                                      | `src/app/[locale]/offline-badge.tsx`                                                                                                                                                                                                                    |
| `supabaseMfa()` in the policy and in RLS                                                       | `src/policy.ts`: an owner deletes a draft quote only from an `aal2` session. `permdock generate --only rls` compiles it into the `quotes_delete` policy as `permdock_assurance_met()`, and `supabase/tests/050_quote_status.test.sql` proves both sides |
| Step-up on `insufficient-user-authentication`                                                  | On `/en/acme/quotes/<id>`, Olivia's Delete button becomes Verify to delete; `/en/step-up` raises the session with better-supabase's `verifyMfa`. `onDenied` in `src/permdock/server.ts` answers a server-side step-up denial with `unauthorized()`      |

To try the step-up, sign in as Olivia, add the TOTP secret `JBSWY3DPEHPK3PXP` (the seeded demo authenticator, local only) to an authenticator app, open a draft quote and choose Verify to delete. `supabasePasskey()` works the same way for a passkey sign-in, which Supabase Auth has in beta; the example sticks to TOTP so it runs on the local stack.

Next.js 16.5 turns `durableUseCacheEntries` on by default. That flag does not keep an entry that reads environment variables by a computed name, which better-supabase and `@supabase/server` do, so the shared `"use cache"` reads fill again after a deploy ([vercel/next.js#102094](https://github.com/vercel/next.js/pull/102094)).

## Verify instant navigation

```bash
pnpm --filter @permdock/example-next-better-supabase test:e2e
```

Needs Docker. Runs `serve` with `EXPOSE_TESTING_API=1` on `http://127.0.0.1:3589`, then runs `tests/instant/*.instant.ts` with `instant()` from `@next/playwright` at 1280 px and 390 px. The specs cover the initial load of `/en/acme/staff` and `/en/portal/acme/quotes` and the soft navigation from Staff to Quotes. `cold-then-warm.instant.ts` goes back from Quotes to Staff under the lock and expects the staff read time from the first visit. Under the lock each spec expects the shell and the skeleton, and expects the RLS-read list to be absent. Install Chromium once with `pnpm --filter @permdock/example-next-better-supabase exec playwright install chromium`.
