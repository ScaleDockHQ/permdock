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
- `supabase/service/realtime/authz.sql`: the policy for that Realtime topic. A migration applies it, because the declarative sync covers `public`, `permdock` and `app` only.

## Join links

An owner or helper makes a link, and whoever opens it and chooses "Join this world" becomes a player.

- `world_join_links` keeps the SHA-256 hash of the token, and no client can read it. The token travels in the URL fragment, which a browser sends to no server.
- `create_join_link()` runs as the caller. Its insert needs `world.invite`, and the trigger of `rls.assignments` refuses a role the caller may not hand out.
- `accept_join_link()` is `security definer`. It refuses `owner` and asks `permdock_can_assign_any_for` whether the link's creator may still hand out the role. An unknown, revoked, expired, full or refused link gets the same error.

## Classes

A class stands beside the worlds, and the pages have no screen for it. The `teacher` role sits on `permissions.class`, read from `class_teachers`. A pupil holds no role: `class_pupils` links them to the class, and `app.my_pupil_ids()` lets the teacher read their `mission_results` in every world. While a lesson is open, the restrictive policy `mission_results_in_open_lesson` refuses a pupil's other missions.

No client writes `class_pupils`, because a teacher who could add any user id could read that user's progress. See [A group beside the tenant](https://permdock.com/docs/concepts/tenancy#a-group-beside-the-tenant).

## Realtime topic

`src/topics.ts` defines `world:{worldId}:{map}:down`. `scripts/topics.ts` writes its policies with `topicPolicy`: a member who holds `world.play` joins, and one who holds `world.update` sends. Both also need a live seat on the map, which `take_seat()` gives for a minute and the app's own restrictive policies in `supabase/service/realtime/world_down_seat.sql` check.

Realtime keeps its answer until the client sends a new token, so a removed member receives for at most `jwt_expiry` (900 seconds in `supabase/config.jsonc`). See [Realtime topics](https://permdock.com/docs/adapters/better-supabase#realtime-topics).

## Size

Measured with `pnpm build` on 2 January 2027, gzip:

| File          | Size     | Holds                                          | Loaded        |
| ------------- | -------- | ---------------------------------------------- | ------------- |
| `index-*.js`  | 165.7 kB | React, supabase-js, better-supabase, zod       | at once       |
| `worlds-*.js` | 38.0 kB  | PermDock, the browser manifest and these pages | after sign-in |

`permdock/react` with `localSnapshot` alone is 30,986 bytes (`tests/bundle/src/consumers.json`).

## Tests

```bash
pnpm --filter @permdock/example-vite-better-supabase supabase:test
pnpm --filter @permdock/example-vite-better-supabase test:e2e
```

Both need the running stack. `supabase:test` runs pgTAP over the policies. `test:e2e` builds the app and runs Playwright: a player's direct calls are refused and the rows stay as they were, two worlds are checked on one screen, a role change and a removal reach an open tab, the sign-in page loads no PermDock code, and Realtime closes a removed member's channel when the token refreshes. Install Chromium once with `pnpm --filter @permdock/example-vite-better-supabase exec playwright install chromium`.
