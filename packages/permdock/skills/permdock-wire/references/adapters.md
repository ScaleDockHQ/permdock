# Adapter factories

Every server adapter exports `createPermDock`. The import path names the framework. The implementation entries `permdock/resend`, `permdock/chat-sdk` and `permdock/workflow-sdk` export functions named after what they return, not a factory. Agent runtime adapters (AI SDK, Claude Agent SDK, Eve, OpenAI Agents SDK, MCP, A2A, WebMCP, terminal) are in the `permdock-agents` skill; ORM adapters and Convex in the `permdock-data` skill. React has no factory: it exports hooks and `<Protected>` from `permdock/react`.

## Next.js — `permdock/next`

File: `src/permdock/server.ts`

```ts
import { createPermDock } from "permdock/next";

import { policy } from "../policy";

export const {
  getPermDock,
  getPermission,
  requirePermission,
  PermDockProvider,
  permdockHandler,
} = createPermDock(policy, { subject: async () => getUser() });
```

Needs Next.js 16.3 or later. Guard with `getPermission(permissions.post.update, post)` or `assert`. For a page or Server Action that must stop on a denial, `await requirePermission(permission, data, { tenant })` calls `forbidden()` (or `unauthorized()` for a signed-out user); enable `experimental.authInterrupts` and add `app/forbidden.tsx` and `app/unauthorized.tsx`. When only part of a page is gated, let a Server Component `assert` inside `<PermissionBoundary denied={...} approval={...}>` from `permdock/next/client` (with a `Suspense` inside it); `usePermissionBoundary()` in the fallback gives the permission, the approval `token` and `retry()`. Client components use `permdock/react` inside the server `PermDockProvider`, which never awaits: it streams a `snapshotPromise`, and permission hooks answer `pending` until it lands (add `suspend` to make them suspend).

With `cacheComponents`, when permission UI (nav items, row actions) must be prefetched, the app owns the cache directive and `getSnapshot` fills it. Without the factory, call `snapshotFor` and set `cacheLife(cacheLifeFor(snapshot))` and `cacheTag(snapshotTag(sub))` yourself. `getSnapshot({ omitStatic: true })` with the generated `clientBundle` as the provider's `bundle` prop keeps declared roles' grants out of the snapshot. Never put `'use cache'` inside PermDock calls, and never read `headers()` / `cookies()` in a function you mean to cache outside `'use cache: private'`:

```tsx
// src/permdock/snapshot.ts
import { getSnapshot } from './server'; // the createPermDock factory from permdock/next

export async function loadSnapshot(org: string) {
  'use cache: private';
  // Sets cacheLife(cacheLifeFor(snapshot)) and cacheTag(snapshotTag(sub), ...tags) in this scope.
  return getSnapshot({ tenant: org, tags: [`org:${org}`] });
}

// app/[org]/layout.tsx: keep it synchronous
<PermDockProvider snapshot={params.then(({ org }) => loadSnapshot(org))}>
```

A layout fetches and never decides: it does not re-render on navigation and does not stop the segments below it from rendering. Check in pages (`requirePermission`), leaf Server Components, `'use cache: private'` loaders that return only readable rows, Server Actions and Route Handlers; a client `<Protected>` only hides UI.

Hooks under the provider's snapshot never suspend: they deny with `status: 'pending'` until it resolves, so render a skeleton for `pending` (or `<Protected pending>`); pass `suspend` to the provider only when readers should wait inside a Suspense boundary.

After a role change: `updateTag(snapshotTag(user))` in the Server Action; `revalidateTag(tag, { expire: 0 })` in a Route Handler (not `'max'`, which would keep serving the revoked grant). Pages whose permission UI must be instant export `instant = true`; a rarely visited admin page exports `prefetch = 'force-disabled'`. Resource links that should carry their gated actions use `<Link prefetch={true}>` with the check in a `'use cache: private'` function keyed on the resource id. In `proxy.ts`, use `mayAccess(policy, claims, permission, { tenant })` (optimistic, never a decision). Both reach only the acting browser; for other members, call `useAuthzSync({ on: [trigger], version })` from `permdock/next/client` in a Client Component in the root layout: it refreshes the store, calls `router.refresh()` once per burst of events, and catches up when a hidden route is shown again. Without `experimental.authInterrupts`, pass `interrupts: 'not-found'` so `requirePermission` calls `notFound()`. `getPermDock({ stage: 'navigation' })` or `'prefetch'` defers a check to that navigation stage; never inside `'use cache'`. `protectAction(permission, { input, updateTags, submission, refresh })` expires the tags `updateTags(input)` returns, answers a replayed `submission` key with the first result (pass a shared `submissions` store on more than one server), and calls `refresh()` only with `refresh: true`. A `'use cache: remote'` entry shared between users is keyed on `sharedCacheKey(permdock, permissions)` plus the query arguments, never on `grantFingerprint` alone. `<Protected deferred>` lets a flip to granted animate inside `<ViewTransition>`; a revoke still shows at once. Keep the `[org]` layout synchronous and never read `cookies()` outside the private-cached loader. With a slug in the URL (`[orgSlug]`), resolve it to the org id in a `'use cache'` lookup that reads no session, call `notFound()` for an unknown slug, and pass the id to `snapshotFor`, `requirePermission` and `getPermDock`. Export `const { POST, GET } = permdockHandler()` from `app/api/permdock/route.ts`, or pass `endpoint: false` when every client check is portable; then a closure grant read by `usePermission` is denied with reason `server-only` (`permdock doctor` PD044 warns). Guide: [Next.js Cache Components](https://permdock.com/docs/guides/next-cache-components).

## Hono — `permdock/hono`

```ts
import { createPermDock } from "permdock/hono";

export const { middleware, protect, permdockHandler } = createPermDock(policy, {
  subject: (c) => c.get("user"),
});

app.use("*", middleware());
app.delete(
  "/posts/:id",
  protect(permissions.post.delete, (c) => loadPost(c)),
  handler,
);
```

Every HTTP adapter takes `tenant` (for example `(c) => c.req.param('org')`), resolved again on each `protect` where route params exist, plus `limits` (`limits(store)` over a `LimitStore`, for quota grants) and `pdp` (`getPermDock` from `permdock/pdp`). A `protect` loader's result is validated against the resource schema; pass `{ trusted: true }` as the third argument only when the loader returns a row the server loaded itself. `assert` inside a handler becomes the same 403 Problem Details as a guard denial; no `onError` wiring is needed.

Streams and sockets: pass `revocations: memoryRevocationFeed()` (from `permdock`) and open a connection after `protect` succeeded. `sse` drops items the subscriber cannot read and ends with an `event: permdock` frame on revocation; await it last. `socket` closes a WebSocket with `1008`. Check inbound socket messages with `conn.check(permission, data)`, which validates the message data; a denial keeps the socket open.

```ts
app.get(
  "/projects/:id/events",
  protect(permissions.project.read, loadProject),
  async (c) => {
    const conn = await connection(c, {
      permission: permissions.project.read,
      data: c.get("permdockData"),
    });
    return streamSSE(c, async (stream) => {
      await sse(conn, stream, projectEvents(conn.signal), {
        items: permissions.project.read,
      });
    });
  },
);
```

Publish `revocations.revoke({ principal, tenant, kind: 'changed' })` from your role-edit code so open connections revalidate.

For a React Router loader, `createPermDock` from `permdock/server` returns `getSnapshot(request, { tenant })`: the snapshot a client provider takes, built from the request's own subject. Send it with `snapshotHeaders(snapshot)` from `permdock/server`, which sets a private `Cache-Control` from the snapshot's expiry. Docs: [loader snapshots](https://permdock.com/docs/adapters/server-kernel).

## React (Vite) — `permdock/react`

No factory. The server builds a snapshot (`permdock.snapshot()` or `fromSnapshot` on snapshot JSON) and the client wraps the tree:

```ts
import { PermDockProvider, Protected, usePermission } from "permdock/react";
```

`permissions.ts` may be imported on the client. `policy.ts` may not.

To ship less client JavaScript, check in a Server Component with `getPermission` (no provider). `permdock/react` answers `usePermission(permission)` and `<Protected permission>` from the snapshot's `typeLevel` table; the evaluator loads as a separate chunk when a hook needs a `Decision` or row data (`usePermission(permission, data)`, `useDecision`, `useGate`, `usePermDock`). Those hooks suspend, so wrap them in `<Suspense>`.

## AuthZEN — `permdock/authzen`

```ts
import { createPermDock } from "permdock/authzen";

export const { permdockHandler } = createPermDock(policy, {
  subject: fromBearer,
  resources: { post: { data: (id) => loadPost(id), list: () => listPosts() } },
});
```

`permdockHandler()` returns one Fetch handler that serves `POST /access/v1/evaluation`, `/evaluations`, `/search/action`, `/search/resource`, `/search/subject` and `GET /.well-known/authzen-configuration`. PEP authentication is required (`401` unless `anonymous: true`). The body `subject` is the evaluation principal when the PEP is trusted (default). Unknown actions return `decision: false` with `context.reason: 'unknown-permission'`. Omit `subjects.list` to drop search/subject from discovery. A custom PDP that evaluates delegated callers outside `createPermDock` calls `coveredByDelegation(permission, delegation, resourceId, hasActor)` from `permdock` instead of re-implementing scope, `authorization_details` and GNAP `access` matching.

## OpenAPI — `permdock/openapi`

```ts
import { createPermDock } from "permdock/openapi";

const { describe, securitySchemes, overlay } = createPermDock(policy, {
  scheme: { name: "oauth", type: "oauth2", flows: { authorizationCode: {} } },
  target: "3.2",
});
```

`describe(permission)` returns `security` plus `x-permdock-permissions`. `overlay()` emits an Overlay 1.1; `overlay({ version: '1.2' })` emits reusable actions, only for an applier that reads Overlay 1.2, because one that skips them publishes operations without `security`. `target: '3.3'` emits the pinned Security Profile draft next to `x-permdock-securityProfile`. `scheme.type: 'gnap'` throws and emits nothing. CLI: `permdock openapi emit --doc openapi.json`; add `--arity` when a generated MCP server or SDK needs `x-permdock-arity` (instance or collection, and the id path parameter).

In a contract package that must not import the policy, use `securityFor(permission, { scheme?, anyOf? })` and `permissionsExtension(permissions)` from `permdock/openapi`: they take permission references only and return the same `security` and `x-permdock-permissions` as the server's `openapi.security(permission)`. They never mark a permission public and omit `x-permdock-conditions` and `x-permdock-approval`; those need the policy.

## React Native — `permdock/react-native`

No factory. Same hooks and `<Protected>` as `permdock/react`, plus `storage` so Expo Router `Stack.Protected` can answer on the first frame:

```ts
import { PermDockProvider, usePermission } from "permdock/react-native";
```

`subjectId` is required: the signed-in user's id, or `null` when signed out. A stored snapshot of another principal is cleared. `storage` is `{ getItem, setItem, removeItem }`; `secureStoreStorage(SecureStore)` and `mmkvStorage(mmkv)` wrap Expo SecureStore and MMKV. `snapshotUrl` revalidates in the background; `subscribeForeground={appStateForeground(AppState)}` revalidates on return to the foreground. For Expo Router guards use `usePermissionGuard(permission, data?)`, which is `false` while `pending`, and `useSnapshotReady()` for a splash screen. `permdock.clear()` drops the persisted snapshot on sign-out. Do not import `policy.ts` on the client.

To answer guards from synced rows, write `localSnapshotManifest(policy)` (from `permdock`) to a JSON file at build time and pass `source={localSnapshot({ manifest, read, subscribe })}`. `read()` returns `{ principal: { id, tenant, roles, memberships, attributes }, customRoles }` from the local database; `subscribe` re-reads on row changes. It decides like the server snapshot except relation grantees (server-only). With a `tenant`, the assignable roles, permissions and levels match the server's for the same rows. Never import `policy.ts` into the app for this. A web app with no server imports `localSnapshot` from `permdock/react` and passes `source.get()` as `snapshotPromise` and `() => source.get()` as `fetchSnapshot`, both created once per user; `tenants: "all"` lists every tenant the user belongs to. Row security decides; the snapshot only hides UI. Docs: [native](https://permdock.com/docs/adapters/react-native#local-snapshot), [web](https://permdock.com/docs/adapters/react#local-snapshot).

For an offline app on PowerSync, set `powersync: { resources, out: 'sync-config.yaml' }` in `permdock.config.ts` and run `permdock generate --only powersync`: one edition 3 Sync Stream per name in `resources`, from the `rls.tables` and `rls.memberships` the RLS generator reads. A helper does not add a stream. It under-syncs, never over-syncs: a resource with a deny grant gets no stream, and a grant with a global role, approval, break-glass, validity, request context or a condition without a Sync Streams form syncs nothing, each with a warning. The app reads what does not sync from the server. It also writes `permdock_*` streams for the user's own membership, global-role and custom-role rows; with `powersync.manifest` set it writes the manifest too, and `powerSyncSource(db, { manifest, queries, read })` from `permdock/react-native` builds the local snapshot from `db.watch` queries. `permdock powersync verify` fails when a stream holds a fixture row the policy denies; doctor PD058 flags a stale file or manifest. Doctor PD065 lists server-only grants read from React Native code, which the device denies offline. Docs: [`permdock powersync`](https://permdock.com/docs/cli/powersync).

For role and tenant changes on Supabase, pass `refreshOn={nativeRefresh({ supabase, appState: AppState, netInfo, powersync: { db, connector, manifest } })}`: on the user's private `authz:<uid>` topic it refreshes the session, reconnects PowerSync so streams that read token claims see the new ones, then refreshes the snapshot. `powerSyncSource` sets `snapshot.authzVersion` from the hook's version table when the manifest names it. `generate` does not add a stream for that table. PD084 names streams that read token claims; a fixture with `after` and `expected: "changed"` makes `permdock powersync verify` check that their rows follow the change. Docs: [role and tenant changes](https://permdock.com/docs/adapters/react-native#role-and-tenant-changes).

## Express — `permdock/express`

```ts
import { createPermDock } from "permdock/express";

export const { middleware, protect, errorHandler } = createPermDock(policy, {
  subject: (req) => req.user ?? null,
});

app.use(middleware());
app.delete(
  "/posts/:id",
  protect(permissions.post.delete, (req) => loadPost(req.params.id)),
  handler,
);
app.use(errorHandler());
```

Converts `IncomingMessage` to Fetch, then delegates to `permdock/server`. Denials are `403 application/problem+json`; anonymous callers get `401` plus `WWW-Authenticate`. A PermDock error thrown by `middleware()`, `protect` or the decision routes becomes Problem Details; any other error goes to `next(err)`.

## Fastify — `permdock/fastify`

```ts
import { createPermDock } from "permdock/fastify";

export const { middleware, protect } = createPermDock(policy, {
  subject: (request) => request.user ?? null,
});

await app.register(middleware());
app.delete(
  "/posts/:id",
  {
    preHandler: protect(permissions.post.delete, (request) =>
      loadPost(request.params.id),
    ),
  },
  handler,
);
```

Registers a `fastify-plugin`-style root plugin (`skip-override`) that decorates `request.permdock`. A route with `config: { permdock: false }` (a health check) builds no instance. Denials are `403 application/problem+json`; anonymous callers get `401` plus `WWW-Authenticate`.

## Elysia — `permdock/elysia`

```ts
import { createPermDock } from "permdock/elysia";

export const { middleware, protect } = createPermDock(policy, {
  subject: ({ store }) => store.user ?? null,
});

const app = new Elysia()
  .use(middleware())
  .delete("/posts/:id", handler, {
    beforeHandle: protect(permissions.post.delete, ({ params }) =>
      loadPost(params.id),
    ),
  });
```

Fetch-native plugin via `derive`. Denials are `403 application/problem+json`; anonymous callers get `401` plus `WWW-Authenticate`. For `.ws` routes, `connection(ws, { permission })` in `open` returns the socket's connection (memoised); it closes the socket with `1008` when revoked.

## Meta-framework servers — `permdock/sveltekit`, `permdock/astro`, `permdock/solid-start`, `permdock/tanstack-start`, `permdock/h3`

Each `createPermDock` returns `{ middleware, protect, getPermDock, getSnapshot, connection, permdockHandler, openapi }`; all but TanStack Start add `withPermDock(handler)`, which types the instance for a handler without a check and answers a thrown PermDock error with Problem Details. `protect(target, data?, options?)` takes a permission, an operation from `defineOperations` or `null`; a loader that returns `null` or `undefined` answers `404`. The kernel caches one instance per request and tenant, so `middleware()` plus `protect` builds one. Nitro and Nuxt server routes are h3 handlers and use `permdock/h3`; there is no `permdock/nitro` or `permdock/nuxt`.

| Entry                     | `subject` receives             | `middleware()` goes in                                    | Instance and row land on                                                                    | Docs                                                                |
| ------------------------- | ------------------------------ | --------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `permdock/sveltekit`      | `RequestEvent`                 | `export const handle` in `src/hooks.server.ts`            | `event.locals.permdock`, `event.locals.permdockData`                                        | [SvelteKit](https://permdock.com/docs/adapters/sveltekit)           |
| `permdock/astro`          | `APIContext`                   | `export const onRequest` in `src/middleware.ts`           | `context.locals.permdock`, `context.locals.permdockData`                                    | [Astro](https://permdock.com/docs/adapters/astro)                   |
| `permdock/solid-start`    | the h3 event under the request | `createMiddleware([middleware()])` in `src/middleware.ts` | `event.context.permdock` (middleware); `event.locals.permdock`, `permdockData` (API routes) | [SolidStart](https://permdock.com/docs/adapters/solid-start)        |
| `permdock/tanstack-start` | the Fetch `Request`            | `requestMiddleware` in `createStart`                      | middleware `context.permdock`, `context.permdockData`                                       | [TanStack Start](https://permdock.com/docs/adapters/tanstack-start) |
| `permdock/h3`             | `H3Event`                      | `app.use(middleware())`                                   | `event.context.permdock`, `event.context.permdockData`                                      | [h3](https://permdock.com/docs/adapters/h3)                         |

```ts
// SvelteKit: src/hooks.server.ts, then src/routes/api/posts/[id]/+server.ts
export const handle = middleware();
export const PATCH = protect(permissions.post.update, (event) =>
  loadPost(event.params.id),
)((event) => Response.json(event.locals.permdockData));

// Astro: src/middleware.ts; endpoints wrap like SvelteKit with context.locals
export const onRequest = middleware();

// SolidStart: src/middleware.ts, registered with solidStart({ middleware: "./src/middleware.ts" })
export default createMiddleware([middleware()]);

// TanStack Start: src/start.ts, then a server route
export const startInstance = createStart(() => ({
  requestMiddleware: [middleware()],
}));
export const Route = createFileRoute("/api/posts/$id")({
  server: {
    middleware: [protect(permissions.post.update, postFromPath)],
    handlers: { PATCH: ({ context }) => Response.json(context.permdockData) },
  },
});

// h3 (Nitro, Nuxt server routes)
app.use(middleware());
app.patch(
  "/posts/:id",
  withPermDock<Post>((event) => update(event.context.permdockData)),
  {
    middleware: [
      protect(permissions.post.update, (event) =>
        loadPost(event.context.params?.id),
      ),
    ],
  },
);
```

The decision endpoint is `export const { GET, POST } = permdockHandler()` (SvelteKit, Astro, SolidStart), `server: { handlers: permdockHandler() }` (TanStack Start) or `app.all("/api/permdock", permdockHandler())` (h3). Pages and forms call `getPermDock` and check with `can` or `assert`: a SvelteKit form action or `load` maps a thrown PermDock error to `error(403)`, an Astro page calls `getPermDock(Astro)` and redirects, a SolidStart server function calls `getPermDock(getRequestEvent())`, and a TanStack Start server function calls `getPermDock(getRequest())`. TanStack Start route params are not on the `Request`; parse them from `request.url`. Route `beforeLoad` and `loader` also run on the client, so they are never the guard. Astro needs `output: "server"` or `prerender = false` on the guarded route. `App.Locals` augmentation is left to the app.

## Nest — `permdock/nest`

```ts
import { createPermDock } from "permdock/nest";

export const { PermDockModule, Protect, InjectPermDock } = createPermDock(
  policy,
  { subject: (request) => request.user ?? null },
);

@Module({ imports: [PermDockModule.forRoot({ guard: "global" })] })
export class AppModule {}
```

`forRoot({ guard: 'global' })` registers `PermDockGuard` as `APP_GUARD`. `Protect` attaches a permission (and optional loader) to a handler or class; `Protect(null)` only requires a principal. Rules sharing one loader function run it once per request. Without decorator syntax (erasable TypeScript only), apply decorators with `decorateMethod(Controller, 'update', Patch(':id'), Protect(permissions.post.update))`. Denials are `403 application/problem+json`; anonymous callers get `401` plus `WWW-Authenticate`. Works on `@nestjs/platform-express` and `@nestjs/platform-fastify`. `permdockHandler({ path: ':org/permdock' })` mounts the decision controller where you choose. In a gateway, call `connection(client, client.request, { permission })` in `handleConnection` and `.close()` in `handleDisconnect`; `PermDockGuard` then checks each `@SubscribeMessage` through it.

## Node — `permdock/node`

```ts
import { createPermDock } from "permdock/node";

export const { getPermDock, protect, send, permdockHandler } = createPermDock(
  policy,
  { subject: (req) => userFromCookie(req.headers.cookie) },
);
```

Converts `IncomingMessage` to Fetch, then delegates to `permdock/server`. Denials are `403 application/problem+json`; anonymous callers get `401` plus `WWW-Authenticate`. Express and Nest reuse `toRequest` / `sendResponse`. The body is read only when consumed, so a body parser after `getPermDock(req)` still works. There is no error hook: wrap handlers that call `assert` and `send(res, problemFromError(error))` (from `permdock/server`) when it returns a `Response`.

## tRPC — `permdock/trpc`

```ts
import { createPermDock } from "permdock/trpc";

export const { middleware, protect, permdockHandler } = createPermDock(policy, {
  subject: (opts) => opts.ctx.user ?? null,
});

const procedure = t.procedure.use(middleware());
procedure
  .input(z.object({ id: z.string() }))
  .use(protect(permissions.post.delete, ({ input }) => loadPost(input.id)))
  .mutation(({ ctx }) => deletePost(ctx.permdockData));
```

`protect` throws `TRPCError` (`FORBIDDEN`, `BAD_REQUEST`, `UNAUTHORIZED`) with Problem Details as `cause`; pass `errorFormatter` to `initTRPC.create` so clients see it under `data`. `ctx.permdock.assert` in a resolver maps to the same error. Read the tenant from each procedure's input (`tenant: (opts) => opts.input?.org`) so a batch never shares one; `request: (ctx) => ctx.req` names the Web `Request` when the context holds it elsewhere. `permdockHandler()` returns the decision endpoint as a Fetch handler. `openapi.security(permission)` is the `trpc-to-openapi` meta fragment. `protect([a, b], load, { anyOf: true })` needs one of a permission list (all-of without `anyOf`); `protect(permission, undefined, { rows: (opts) => loadMany(opts.input.ids) })` checks every row of a batch and passes the rows as `ctx.permdockData`. oRPC's `protect` takes the same options. On a subscription, `protect(permission, load, { items })` ends the iterator with `UNAUTHORIZED` or `FORBIDDEN` when the session is revoked or the permission re-denied, and drops items the subscriber cannot read; pass `revocations`.

## oRPC — `permdock/orpc`

```ts
import { createPermDock } from "permdock/orpc";

export const { middleware, protect, permdockHandler } = createPermDock(policy, {
  subject: ({ context }) => context.user ?? null,
});

const base = os.$context<Context>().use(middleware());
base
  .input(z.object({ id: z.string() }))
  .use(protect(permissions.post.delete, ({ input }) => loadPost(input.id)))
  .handler(({ context }) => deletePost(context.permdockData));
```

`protect` throws `ORPCError` (`FORBIDDEN`, `BAD_REQUEST`, `UNAUTHORIZED`) with Problem Details as `data`, and so does `context.permdock.assert` in a handler. Read the tenant from each procedure's input. `openapi.protect` is the same guard; pass `openapi.security(permission)` to oRPC 2's `openapi({ spec })` metadata helper. Event iterators behind `protect(permission, load, { items })` end and filter like tRPC subscriptions. `protect` also attaches to `implement(contract)` procedures, including ones with a declared `output`. Declare `oc.errors({ FORBIDDEN: { status: 403, data: problemDetails } })` with `problemDetails` from `permdock/openapi` and `protect` throws through that constructor: clients get a defined error with `data: ProblemDetails`, and the generated OpenAPI documents the 403 body.

## Vue — `permdock/vue`

```ts
import { permdockPlugin, Protected, usePermission } from "permdock/vue";

createApp(App).use(permdockPlugin, { snapshot, endpoint: "/api/permdock" });
```

Composables return refs (`allowed`, `status`, `decision`). `PermissionBoundary` catches `PermDockDeniedError` and `PermDockApprovalRequiredError` thrown below it and renders its `denied` or `approval` slot. Do not import `policy.ts` on the client.

## Svelte — `permdock/svelte`

```ts
import { setPermDock, permission, Protected } from "permdock/svelte";

setPermDock({ snapshot, endpoint: "/api/permdock" });
const canEdit = permission(permissions.post.update, () => post);
```

Stores are readable (`$canEdit.allowed`). `<PermissionBoundary>` (Svelte 5.3 or later) renders its `denied` or `approval` snippet for a denial thrown below it. Do not import `policy.ts` on the client.

## Solid — `permdock/solid`

```ts
import { PermDockProvider, Protected, usePermission } from 'permdock/solid';

<PermDockProvider snapshot={snapshot} endpoint="/api/permdock">
  <App />
</PermDockProvider>
```

`usePermission` takes an accessor for instance data (`() => post`). `PermissionBoundary` renders its `denied` or `approval` prop for a denial thrown below it. Do not import `policy.ts` on the client.

## OpenTelemetry — `permdock/otel`

```ts
import { instrument } from "permdock/otel";

instrument(permdock, { logger: { info: console.info, warn: console.warn } });
```

HTTP adapters accept the same options as `otel`. `@opentelemetry/api` is optional; without it the adapter writes only through `logger`.

## Adapter hooks

Every HTTP adapter, `permdock/mcp` and `permdock/ai-sdk` take three hooks ([extend PermDock](https://permdock.com/docs/guides/extending)):

- `deniedResponse`: on HTTP, `({ decision, problem, request })` returns Problem Details with extra members, a `Response`, or `undefined`; a status below 300 or a throw keeps the default. On MCP and the agent adapters, `deniedText` returns replacement text only. On Next.js the factory `onDenied` throws or redirects, and also runs for `requirePermission`.
- `context`: returns plain JSON merged into `subject.context`. Return only server-derived values, never a header, body field or tool argument; it is visible in the snapshot.
- `wrap`: wraps each instance after `otel`; `permdock/next` takes it too. Build it with `wrapPermDock(permdock, (inner) => ({ … }))` so `tenant()`, `team()` and `derive()` stay wrapped.

## SCIM — `permdock/scim`

No factory. Mount `scimHandler` and pass `directoryMembershipSource(store)` as `memberships`:

```ts
import {
  scimHandler,
  memoryDirectoryStore,
  directoryMembershipSource,
  tenantFromPath,
} from "permdock/scim";

const directory = memoryDirectoryStore();
export const scim = scimHandler({
  directory,
  tenant: (request) => tenantFromPath(request),
  token: { hash: "sha256", lookup: (tenant) => hashFor(tenant) },
});
```

The handler writes users and groups. It never decides. Unknown or non-assignable role names are stored and dropped when memberships are read. Pass the app's `revocations` feed so a deprovisioned member's open streams revalidate and close.

In production, keep the directory in Postgres: `permdock generate --only scim` writes the tenant-keyed tables (`supabase/schemas/permdock/scim.sql` by default; the `scim({ dialect, schema })` plugin options), and `postgresDirectoryStore(query)` reads and writes them through the same `SqlQuery` function `tableMembershipSource` takes:

```ts
import { postgresDirectoryStore } from "permdock/scim";
import pg from "pg";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const directory = postgresDirectoryStore((text, values) =>
  pool.query(text, [...values]),
);
```

Read memberships through `directoryMembershipSource(directory)`, never through a `tableMembershipSource` over the SCIM tables: the source applies the `externalId` / `userName` match, drops inactive users and enforces `assignable`. For an identity provider that pushes a group as a member of another group, pass `nestedGroups: true` (8 levels above the user's own groups) or `nestedGroups: { depth }` (at most 32); each group counts once and a group past the bound grants nothing. The tables are revoked from `anon` and `authenticated`; the store's connection must own them or be granted on them, never `service_role` in generated SQL.

## Cloud — `permdock/cloud`

No factory for a `PermDock`. `cloud({ url, key, environment })` returns `approvals`, `sink` and `policies` to pass into any adapter, `snapshotsFor(token)` (a `SnapshotSource` for the subject an `at+jwt` proves, sent as `PermDock-Subject`), `catalog.push`, plus the environment `issuer` (`<url>/v1/environments/<environment>`) and its `jwks` URL; `cloudEndpoints({ url, environment })` computes the same two without a key. It never implements `MembershipSource` or `CustomRoleSource` and never decides.

```ts
import { cloud } from "permdock/cloud";

const permdockCloud = cloud({
  url: process.env.PERMDOCK_CLOUD_URL,
  key: process.env.PERMDOCK_CLOUD_KEY,
});

export const { getPermDock } = createPermDock(policy, {
  subject,
  store: permdockCloud.approvals,
  sink: permdockCloud.sink,
});
```

Hosted grants are opt-in per permission. List the permissions a Cloud admin may grant in `definePolicy(..., { hostable: [permissions.auditLog.read] })`, pass `verifier: joseTokenVerifier({ jwks: cloudEndpoints({ url, environment }).jwks })` to `cloud()` (the policy document's issuer and audience are both the environment URL), forward `policies: hostedPolicies(permdockCloud.policies)`, and call `permdockCloud.policies.refresh()` on a timer. Never mark a permission `hostable` when `permdock rls` compiles its table (`permdock doctor` PD020).

An app that calls `permdockCloud.approvals.resolve` also passes `approver: { signer }`, a `TokenSigner` over the app's own key whose JWK Set the Cloud environment trusts. Each resolve then carries a `PermDock-Approver` RFC 9068 `at+jwt` for `verdict.by.principal.id`. Without it, `resolve` throws `approver-unauthenticated`, and a verdict with an actor throws `approver-not-eligible`. The token carries the approver's `roles`, `memberships` and `tenant`; pass `approver: { signer, permissions, relations }` (typically from `approverPermissions` and `approverRelations`) when a request's `approvers` names a `holder()` or `relation()`, because a fact the token lacks counts as not held. Never pass `cloudSigner` here: it refuses `at+jwt` ([approver token](https://permdock.com/docs/adapters/cloud#approver-token)).

`PERMDOCK_CLOUD_URL` and `PERMDOCK_CLOUD_KEY` are server-only. Production `PERMDOCK_CLOUD_URL` is `https://permdock.com/api`, which is also the platform issuer `permdock login` signs in at. The dashboard is `https://app.permdock.com`; the read-only MCP server is `https://permdock.com/mcp`. `PERMDOCK_CLOUD_TOKEN` is a read-only CI key for `permdock cloud pull`; never deploy it with the app. A Cloud outage leaves directory memberships at their last synced state.

## Delivery, chat and automation implementations — `permdock/resend`, `permdock/chat-sdk`, `permdock/workflow-sdk`

These entries fill the feature contracts `permdock/delivery`, `permdock/chat` and `permdock/workflow` with one vendor SDK each. None imports the SDK at runtime: pass in your own client or functions (`resend` 6, `chat` 4 and `workflow` are optional peers). Automations and chat bots are in the `permdock-agents` skill and approval prompts in the `permdock-approvals` skill; install each with `npx skills add ScaleDockHQ/PermDock --skill <name>`.

```ts
import { chatSdkTransport } from "permdock/chat-sdk";
import { createPermDock } from "permdock/delivery";
import { resendTransport } from "permdock/resend";

const delivery = createPermDock(policy, {
  transports: {
    email: resendTransport(new Resend(process.env.RESEND_API_KEY), {
      from: "Acme <billing@acme.test>",
    }),
    chat: chatSdkTransport(chat, { provider: "slack", workspace: "T0ACME" }),
  },
  principals,
  sink,
});
```

- **`permdock/resend`** ([Resend](https://permdock.com/docs/adapters/resend)): `resendTransport(resend, { from?, replyTo?, tags? })` is the email transport; it sends each recipient's idempotency key as Resend's `idempotencyKey`, fans out through `batch.send` and maps Resend errors to retryable or final failures (`resendFailure`). `approvalEmail(prompt, { approvalUrl, product? })` renders an approval prompt that links once to the approval page and has no approve or reject link. `resendWebhook({ resend, secret, sink, replay })` is a fetch handler that verifies the signature, claims each webhook id in a `ReplayStore` (`memoryReplayStore` from `permdock/server`) and writes delivered, bounced, complained, failed and suppressed events to the sink.
- **`permdock/chat-sdk`** ([Chat SDK](https://permdock.com/docs/adapters/chat-sdk)): `chatSdkAuthor(user, adapter, { workspace? })` turns a verified Chat SDK `Author` into a `ChatAuthor` from `userId` only, and returns `null` for bots and the platform. `chatSdkTransport(chat, { provider, workspace?, remember? })` posts direct messages, and `approvalCard(prompt, { approvalUrl, buttons? })` posts the approval prompt with a Review link and buttons that carry the request id, never the token. `approvalActions(permdock, { workspace?, onResult? })` applies those clicks as the clicking user through `ChatPermDock.resolveAction`: `chat.onAction([...actions.actionIds], actions.onAction)`.
- **`permdock/workflow-sdk`** ([Workflow SDK](https://permdock.com/docs/adapters/workflow-sdk)): `startAutomation(workflow, start, run, id, args, options?)` starts a Workflow SDK run only after `WorkflowPermDock.start` grants it, with the run ticket as the first argument. `workflowSdkWaiter({ createHook, resumeHook, sleep? })` is an `ApprovalWaiter` that parks a run on the hook `approvalHookToken(token)` until `waiter.wake(token)`. `authorizeHook(resumeHook, caller, permission, row, token, payload)` resumes a hook only when `caller` is granted the permission; a gone hook denies with `validation` (`cause: 'hook-unavailable'`).

## Better Auth — `permdock/better-auth`

```ts
import {
  subjectFromBetterAuth,
  betterAuthCustomRoleSource,
} from "permdock/better-auth";

const session = await auth.api.getSession({ headers });
const subject = await subjectFromBetterAuth(session, { auth });
const permdock = await getPermDock(policy, subject, {
  customRoles: betterAuthCustomRoleSource(auth),
});
```

Pass the server `getSession` result only. A null session is anonymous. Additional user fields reach `principal.claims` only through `schema`, because a user may edit their own. Memberships come from one `member` query through `auth.$context`. Never call `hasPermission` on the request path.

## Clerk — `permdock/clerk`

```ts
import { subjectFromClerk } from "permdock/clerk";

export const { getPermDock } = createPermDock(policy, {
  subject: async () => subjectFromClerk(await auth()),
});
```

Pass `auth()` or a verified session payload only. A plain `{ userId }` object is anonymous. `memberships: 'all'` loads organizations through the Clerk Backend API; create `clerkSubjectResolver({ memberships: 'all', backend, cache: { ttl: 10 } })` once per process to cache each user's list (at most 30 seconds, so a removed membership grants until then). `o:` plans and features from `pla` and `fea` hold only in the session organization.

## Supabase — `permdock/supabase`

```ts
import { subjectFromSupabase, authorizeSql } from "permdock/supabase";

const subject = subjectFromSupabase(claims, {
  claims: {
    roles: "user_role",
    tenant: "tenant_id",
    memberships: "memberships",
  },
  declared: ["member", "admin"],
});
```

`definePermDock(policy, { subject, client })` from `permdock/supabase` binds claims, a backend client and the caches without `better-supabase`. `app.fromClaims(claims)` and `app.fromClient(supabase)` (through `getClaims()`, never `getSession()`) return the instance, and `createPermDock(app)` from `permdock/supabase/middleware` plugs it into a `@supabase/middleware` pipeline with `subject` defaulted. `supabase()` from `permdock/cli/plugins/supabase` generates the RLS SQL, the hook and the manifest in one plugin.

Write the claims with `permdock generate`, which runs every plugin, so it writes the hook whether `supabaseHook()`, `supabase()` or `rls.split` owns it (`--only` takes a plugin name the config lists); `permdock supabase inspect --out` writes the manifest (helper names, tenant claim, budget, claims written) that `authorizationProvider` from `permdock/better-supabase` turns into better-supabase's `authorization` config. No `@supabase/supabase-js` peer. Pair with the RLS output of the same run, or keep SQL as authority and run `permdock rls verify --db-url-stdin` against `sqlFunction` twins ([database-first](https://permdock.com/docs/adapters/rls)); the generic RLS workflow is in the `permdock-data` skill.

With better-supabase, set `auth.authorization: authorizationProvider({ manifest, catalog })` in `better-supabase.config.ts` (with `rls.customRoles` its `canAssign` and `canAssignFor` call `permdock_can_assign_any` and its `_for` form, so custom roles are assignable through better-supabase; regenerate the manifest after turning custom roles on; `roleIn: true` also fills `functions.roleIn` with `permdock_role_in`, so better-supabase 0.77's `membership_roles` trigger refuses another tenant's custom role), pass `authorizer({ policy })` (or `authorizer({ policy, permdockFor })` to share one instance cache with `permdockFor(...).sources(versions)` in oRPC, MCP and `permdock/next`) to the server (`createNext`, `createHono`, `createMcp`) so every `permission` a resource, action, route guard or tool declares is decided by PermDock from the verified claims (`operations` maps tables for `permissions: true`; a missing or anonymous claim denies), build bucket and topic `access` policies with `bucketPolicy` and `topicPolicy` (role and scope only; put any other condition in an `as restrictive` policy guarded by the topic's pattern, and expect a removed member to receive until the token refreshes), and map its session with `subjectFromBetterSupabase(session)` (all from `permdock/better-supabase`): the active tenant's `features` become `principal.plans`. Pass `plans: { keys }` when better-supabase's `entitlements.claim.keys` shortens feature keys, and `apiKeys: { permissions, manifest }` so an `apiKey` session maps to the key's credential subject instead of the anonymous one. For `createMcp` tools, put the permission in `meta`, set `permission: null` and spread `toolPolicy({ permdock })` into the options: tools without one are hidden and refused, and approval-required calls are refused because `createMcp` collects no approvals. Wrap a `CredentialProvider` with `credentialGuard(provider, { permdock, use, revoke? })` so PermDock decides each token use. `authorizationProvider({ ..., approver })` lets holders of that permission approve AI tool calls, never their own. `approvers: { 'ai-tool': holder(p), 'support-session': ..., 'invoice.send': ... }` fills `isApprover` through `permdock_is_approver` (needs `rls.approvals`); only `user()`, `holder()` and `anyOf()` approvers, and a kind it does not name has no approver. `requestApprovers: true` also passes better-supabase's `{approvers}` (the request's current step) to the five-argument `permdock_is_approver`, so a cover from `rls.approvals.delegations` reaches users and managers a block policy names; it needs a better-supabase release that fills `{approvers}`. `rls.approvals: { store: false, delegations: true }` writes the covers without PermDock's store. `blockApprovalStore(approvals, { tenantless })` resolves through the block's `approve` and `reject` with `decidedBy`, and `blockApprovalPolicySource(approvals, { platform, permissions, effects })` maps conditions, effects, `*` and platform policies, dropping what it cannot express so a policy only gets stricter. `accessReviewApplier({ client, reviews, policy, demoteTo?, email?, permdockFor? })` applies a review's revoked items: `update_member_role` to the `demoteTo` role when that role lacks the permission, else `remove_member`, plus `revoke_invitation` for the member's matching invitations, then `markApplied`; pass the reviewer's client so the blocks' own checks run. better-supabase's `createAgentRuntime({ toolApproval })` takes `toolApproval` from `permdock/ai-sdk` as it is. Validate its claims with `betterSupabase.claims(supabaseClaims().extend(appSchema))` (`supabaseClaims` from `permdock/supabase`, any Standard Schema as `appSchema`) instead of a hand-written copy of the claim shape. A `supabase.hook.claims` function that needs the user's organizations calls `<schema>.member_organization_ids_for(user_id)` (generated by `permdock generate --only rls`, executable by `supabase_auth_admin` only) instead of querying the membership tables itself. With a scope named `team` or `teams`, `authorizationProvider` fills better-supabase's `teamIdsOf` with `<schema>.member_team_ids_of(user)`, which answers only for the caller, so with `blocks.permissions.model: 'provider'` better-supabase's `team_ids_of()` and team-sharing policies read PermDock's memberships. A token Supabase's OAuth server issued to a third-party app (`client_id`) becomes an `oauth-client` actor limited to its `scope`; `deny(permission, { to: actor('oauth-client') })` keeps such apps out, in the app and, through the RLS generator, in Postgres. A better-supabase support session (`act.kind: 'support'`) is actor kind `support` with `sessionId` and `readOnly`, and `actingAs` (`act.kind: 'impersonation'`) is kind `impersonation`; neither has a delegation, so they reach nothing until a policy delegation names `actor('support')` or `actor('impersonation')`, and `readOnly: true` (also when `read_only` is absent) narrows that to read-only permissions. An agent token (`act.kind: 'agent'`) is kind `agent` with `tools` (none without the claim) and `readOnly` (`true` without the claim). Generated RLS adds a restrictive policy per table and write command that refuses these actors unless `act.read_only` is `false` ([support access](https://permdock.com/docs/guides/support-access)). With `rls.anonymousSignIns: 'deny'`, pass `anonymousSignIns: 'deny'` to the subject mapper too (doctor PD057). Check a deployed database against the generated policies with `permdock rls verify --introspect`.

The other better-supabase slots, all from `permdock/better-supabase` ([better-supabase](https://permdock.com/docs/adapters/better-supabase)): `hookCan(permdock)` and `handlerCan({ getPermDock })` are the `can` options of `authorizeHook` and `protectWebHandler` in `better-supabase/workflow-sdk`; they decide with no row unless the `data` option loads one (`hookCan(permdock, { data: (tenant, key) => row })`, `handlerCan(source, { data: (request, key) => row })`), so without it a permission with a row condition denies, and `handlerCan` answers `undefined` (401) without a signed-in principal. `blockRunSource(db.workflows.runs)` is the `runs` option of `permdock/workflow`: a run ticket acts only while its run in `workflows.workflow_runs` is queued, running or waiting, uncancelled and in the ticket's tenant, so start the PermDock run with the block run's id. `blockToolApproval(db.aiChat.approvals, { tenant })` is the application tool approval for `composeToolApproval`: the tenant's ai-chat tool policies (`auto`, `ask`, `deny`) apply only to calls PermDock grants, and a missing tenant or a failed read denies. `supportPolicy({ policy, options?, writable?, approval?, approved? })` is the `authorize` option of `supportSessions`; it decides each start with `decideSupportSession` as the admin, and an `approval-required` start passes only once `approved(input, pending)` returns `{ approvedBy }` for an approver other than the admin. `subscriberPolicy({ policy, principals, events, row?, sender? })` filters outbox, webhook or realtime subscribers to those who may read the event (exact type, then the longest `prefix.*`, then `*`; a type with no entry reaches no one). `principalSource({ claims, identities? })` is a `PrincipalSource` over the claims better-supabase mints, for `decideFor`, `subscribersFor` and delivery; only links the app created through a signed-in flow or a verified address go in `identities`. `authorizationHooks({ policy, claims, service?, principals?, events?, approvers?, support?, tickets? })` is the `authorization` option of `createServer`: it answers automation publish and run-as, delegated OAuth scopes, `approverOf`, identities, delivery audiences, support sessions and run tickets from the claims better-supabase mints now, never from the request.

`claims` is whatever Supabase verified: `data.claims` from `supabase.auth.getClaims()` on an `@supabase/ssr` server client, or `jwtClaims` from `@supabase/server` (`ctx.jwtClaims` in `withSupabase` or a `pipeline`, and `c.var.jwtClaims` after a framework bridge such as `toHono([withClaims(), withPermDock()])`). `@supabase/server/adapters/*` and `c.var.supabaseContext` are deprecated and removed on 1 December 2026; do not write new code against them ([Hono, H3, Elysia and NestJS](https://permdock.com/docs/adapters/supabase#hono-h3-elysia-and-nestjs)). Pass `null` for anonymous callers; never `getSession().access_token` (unverified). An API-key auth mode (`secret`, `publishable`) has `jwtClaims: null` and is the anonymous subject, not a user.

Share links reach RLS through `exchangeCapability`; see the `permdock-credentials` skill.

Supabase specifics for generated RLS (the generic flags and parity checks are in the `permdock-data` skill):

- Point the seeds at the migrations directory (`rls({ seeds: { out: 'supabase/migrations/' } })`) so the RLS generator writes a new timestamped seeds migration only when the `role_permissions` rows change; never rewrite an applied seeds migration in place.
- Declarative Schemas 2.0 (pg-delta) is the default. It needs Supabase CLI 3.6.0 or later, whose default diff engine is pg-delta. Set `rls({ target: 'sql', split: ['helpers', 'seeds', 'indexes', 'policies', 'hook'], seeds: { out: 'supabase/migrations/' } })` with no `out` and run `permdock generate --only rls`: it writes `supabase/schemas/permdock/{helpers,indexes}.sql`, `public/policies/permdock.sql` and `permdock/functions/custom_access_token_hook.sql`, grants included. `supabase db schema declarative sync --no-apply -f <name>` writes the migration; the seeds migration must sort after it, so on the first run print the seeds (`seeds: { out: '-' }`), sync, then generate again. Never put the `role_permissions` rows in a schema file: pg-delta rejects data. Never set `grantsOut` here; it is refused. `permdock doctor` PD068 fails while the project config sets `[experimental.pgdelta] enabled = false`, PD136 warns about an older Supabase CLI and about the boolean `[experimental] stack` (write `[experimental.stack] enabled`), and PD069 lists `schema_paths` and numbered parts left over from migra.
- Opt out only for a project that is not on pg-delta: `supabase.schemas: 'migra'` (or `[experimental.pgdelta] enabled = false`) for `supabase db diff`, `supabase.schemas: 'migrations'` for hand-written migrations. The `rls({ schemas })` option overrides both ([schema workflow](https://permdock.com/docs/cli/rls#schema-workflow)).
- Under `migra`, set `rls({ split: ['helpers', 'seeds', 'policies', 'hook'], out: 'supabase/schemas/identity/056_permdock_{part}.sql', seeds: { out: 'supabase/migrations/' } })` and write the schema and function privileges and the `security_invoker` view option with `grantsOut` into a migration created by `supabase migration new` after the first `db diff`; `db diff` drops those, so never append them to a migration by hand. Table grants and policies stay in the schema files, where `db diff` keeps them. Keep the helpers part ahead of every file that calls the helpers in `schema_paths` (`permdock doctor` PD042, PD043).
- `rls.authorize: 'jwt'` reads the hook's claims: enable the printed `[auth.hook.custom_access_token]` stanza in `supabase/config.toml`. The generated hook writes the canonical `memberships` claim from the `rls.memberships.scopes` tables, so do not hand-write one.
- For more than one membership table, declare `tableMembershipSource` / `junctionMembershipSource` sources once (from `permdock/supabase`, with a `query` on the server), pass the array as `memberships` (wrapped in `claimsFirst(sources, { version: authzVersion({ query }) })` to trust the token until it is truncated or stale), put the same sources under `supabase.hook.memberships` in `permdock.config.ts`, and run `permdock generate --only supabaseHook`; add the printed `config.toml` block (`jwt_expiry = 900`). List member-removal and payout permissions in `definePolicy({ fresh })`.
- When the server has only supabase-js (no `SqlQuery`), never re-read memberships, global roles or custom roles with the admin client: grant `subject_for(p_user)` and `authz_version_for(p_user)` (written next to the hook) to the backend role, expose them through `public` wrappers when `permdock` is not an exposed schema, and use `postgrestSources(admin, { schema, fn, versionFn, policy })`: `claimsFirst(sources.memberships)` (with `onStale: 'reread'` a fresh token costs one version call, and with `policy` a token that claims a custom role costs one `subject_for` call), `customRoles: sources.customRoles(principal)`, and `await sources.subject(userId)` for a job acting for a stored user. Create `postgrestSources` and the `claimsFirst` source once at module scope, never per request or per cache scope: they keep no answers, and `getPermDock` shares each read within one instance.
- When a page builds many instances (Next.js `'use cache: private'` islands, PPR) or an API serves many `GET`s per user, add `versions: memoryVersionCache({ maxStaleMs: 5_000 })` to `claimsFirst(sources.memberships, { onStale: 'reread' })` at module scope. Rendering and `GET` / `HEAD` / `OPTIONS` use intent `read` and share one version call per `maxStaleMs`; `protectAction`, other HTTP methods and core `getPermDock` use `write` and read live. Before a mutation outside `protectAction` in Next.js, call `getPermDock({ intent: 'write' })`. After a role change call `versions.evict(userId)` ([freshness and the version cache](https://permdock.com/docs/adapters/supabase#freshness-and-the-version-cache)).
- When a role table stores a role id (`user_roles.role_id`, `organization_users.role_id` referencing `roles`), read the key through it with `{ through: 'roles', on: { role_id: 'id' }, column: 'key' }`: in `rls.roles`, in `tableMembershipSource` `columns.role` or `junctionMembershipSource` `roles`, and in an `rls.memberships` table's `role`. Never copy keys into the membership table. Keep tenant custom-role keys apart from declared role names.
- When one membership row holds roles in several columns (a `tier` and a `role_id`), list them instead of building a union view: `role: ['tier', { through: 'roles', on: { role_id: 'id' }, column: 'key' }]` in `rls.memberships` and `tableMembershipSource` `columns.role`, `roles: { sources: [...] }` in `junctionMembershipSource`. The row holds every non-null key, and the holder-count triggers stay on the real table.
- When a membership table names a profile instead of a login (`customer_contacts.contact_profile_id` referencing `contact_profiles`, whose `user_id` is the login), read the user through it with `junctionMembershipSource` `user` or `tableMembershipSource` `columns.user`: `{ through: 'contact_profiles', on: { contact_profile_id: 'id' }, column: 'user_id' }`. Never copy `user_id` onto the membership rows. Keep `contact_profiles.user_id` server-owned (PD028).
- For attribute conditions (`principal.claims.attrs.region`), list server-owned columns or `app_metadata.<key>` in `supabase.hook.attrs`, never `user_metadata`, and keep clients from updating those columns (`permdock doctor` PD028).

## Supabase middleware pipeline — `permdock/supabase/middleware`

```ts
import { pipeline } from "@supabase/middleware";
import { withClaims } from "@supabase/server/middleware/claims";
import { subjectFromSupabase } from "permdock/supabase";
import { createPermDock } from "permdock/supabase/middleware";

const { withPermDock, permdockHandler } = createPermDock(policy, {
  subject: (ctx) =>
    subjectFromSupabase(ctx.jwtClaims, {
      claims: { roles: "user_role" },
      declared: ["member", "admin"],
    }),
});

// ctx.permdock inside the handler
export default {
  fetch: pipeline([withClaims(), withPermDock()], async (req, ctx) =>
    ctx.permdock.can(permissions.post.update, await loadPost(req))
      ? Response.json({ ok: true })
      : Response.json({ ok: false }, { status: 403 }),
  ),
};

// or a route guard with Problem Details
pipeline(
  [
    withClaims(),
    withPermDock({
      protect: permissions.post.publish,
      data: (_ctx, req) => loadPost(req),
    }),
  ],
  handler,
);

// AuthZEN evaluations
pipeline([withClaims()], permdockHandler());
```

`@supabase/middleware` is the optional peer (already installed with `@supabase/server`). `withPermDock` requires `jwtClaims` upstream: place it after `withClaims` or `withRequiredClaims`, never first. Run `ctx.supabaseAdmin` / `withPostgresAdminClient` only after `ctx.permdock.assert(...)`; they bypass RLS.

## Remote PDP — `permdock/pdp`

```ts
import { getPermDock, remotePdp } from "permdock/pdp";

const policy = definePolicy(permissions, {
  roles: [member],
  subject: (user) => user && { id: user.id, roles: user.roles },
  providers: [
    remotePdp({ url: process.env.PDP_URL, auth: { bearer: () => token } }),
  ],
});

const permdock = await getPermDock(policy, user);
await permdock.can(permissions.post.read, post);
```

Use `getPermDock` from `permdock/pdp` when `providers` is set. Core `can` / `decide` stay synchronous and deny delegated permissions with `pdp-unavailable`; on the PDP instance `filter` and `where` are async too.

When another organisation runs the PDP inside an OpenID Federation, add `trust: federationTrust({ trustAnchors, entityType })` (also from `permdock/pdp`, created once). The PDP then needs a valid trust chain, and a missing one denies with `pdp-unavailable`.

For OpenFGA or SpiceDB, use `openfga({ url, storeId, map })` or `spicedb({ url, token, map })` as the provider. `map` is one `[permission, (subject, row) => tuple]` pair per delegated permission; `filter` and `where` then use `list-objects` / `LookupResources` ids, so the tuple ids must equal the resource's `id` field. The app writes the tuples.

## Collect-only frameworks (no package)

Nuxt, React Router and Effect have no `permdock/<name>` entry. Add `createPermDockUnplugin.vite()` from `permdock/unplugin` (or `.webpack` / `.esbuild`). Runtime is `permdock/h3` for Nuxt server routes, otherwise `permdock/server` or the matching HTTP adapter, plus `permdock/vue`, `permdock/react` or `permdock/svelte` on the client. Effect Schema is a Standard Schema; Effect HttpApi uses Overlay, not a hook.

Remaining work follows the names on the adapter page under `/docs/adapters/<name>`. Do not invent identifiers.
