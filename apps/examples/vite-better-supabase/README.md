# `@permdock/example-vite-better-supabase`

A browser-only app on [better-supabase](https://www.npmjs.com/package/better-supabase): Vite, React 19, Supabase, no server of its own. A world is the tenant, and a member is its `owner`, `helper` or `player`.

Checks in the browser only hide buttons, because the user controls the browser. Row security in Postgres decides every request.

```bash
pnpm --filter permdock build
pnpm --filter @permdock/example-vite-better-supabase supabase:start
pnpm --filter @permdock/example-vite-better-supabase dev
```

`supabase:start` runs the native Supabase stack and needs no Docker. `dev` reads its URL and publishable key and serves `http://127.0.0.1:3491/`. The page has no sign-up form: add a user in Studio, or run the Playwright tests, which make their own.

## Roles

| Role     | `world.play` | `world.update` | `world.invite` | `world.kick` | `world.delete` | May hand out       |
| -------- | ------------ | -------------- | -------------- | ------------ | -------------- | ------------------ |
| `owner`  | yes          | yes            | yes            | yes          | yes            | `helper`, `player` |
| `helper` | yes          | yes            | yes            | yes          | no             | `player`           |
| `player` | yes          | no             | no             | no           | no             | none               |

A world keeps at least one owner (`min: 1`). `create_world()` lets a user own three worlds.

## Where things live

- `src/permissions.ts` and `src/policy.ts`: the policy. The browser never loads `policy.ts`.
- `permdock.config.ts`: `pnpm gen` writes the helpers, the hook and the policies on `worlds` to `supabase/schemas`, and `scripts/manifest.ts` writes `src/permdock-manifest.json` with `localSnapshotManifest(policy)`.
- `better-supabase.config.ts`: `authorizationProvider` with the same manifest and catalog.
- `supabase/schemas/public/tables/worlds.sql`: the tables, and the app's own policies on `world_members`. The trigger of `rls.assignments` refuses a role the caller may not hand out.
- `src/snapshot.ts`: `localSnapshot` over the user's own `world_members` rows, with `tenants: "all"`.
- `src/app.tsx`: the sign-in form. It loads `src/worlds.tsx`, and PermDock with it, through `import()` after sign-in.
- `src/worlds.tsx`: `PermDockProvider` with `endpoint={false}` and `supabaseRealtimeRefresh`, which reads the memberships again when one changes.
- `supabase/service/realtime/authz.sql`: the policy for that Realtime topic. A migration applies it, because the declarative sync covers `public` and `permdock` only.

## Size

Measured with `pnpm build` on 2 January 2027, gzip:

| File          | Size     | Holds                                          | Loaded        |
| ------------- | -------- | ---------------------------------------------- | ------------- |
| `index-*.js`  | 165.6 kB | React, supabase-js, better-supabase, zod       | at once       |
| `worlds-*.js` | 37.3 kB  | PermDock, the browser manifest and these pages | after sign-in |

`permdock/react` with `localSnapshot` alone is 30,986 bytes (`tests/bundle/src/consumers.json`).

## Tests

```bash
pnpm --filter @permdock/example-vite-better-supabase supabase:test
pnpm --filter @permdock/example-vite-better-supabase test:e2e
```

Both need the running stack. `supabase:test` runs pgTAP over the policies. `test:e2e` builds the app and runs Playwright: a player's direct calls are refused and the rows stay as they were, two worlds are checked on one screen, a role change and a removal reach an open tab, and the sign-in page loads no PermDock code. Install Chromium once with `pnpm --filter @permdock/example-vite-better-supabase exec playwright install chromium`.
