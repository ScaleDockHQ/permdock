---
name: better-supabase-api
description: Build HTTP APIs, Edge Functions and MCP servers on Supabase with better-supabase adapters. Use when adding a route, REST resource, oRPC procedure, Edge Function, MCP tool, AI chat route, knowledge or memory, stored agent, MCP connector, eve agent, Chat SDK bot, resumable stream, third-party credential, OAuth or agent scopes, webhook, background job, cleanup cron or idempotent endpoint.
---

# APIs with better-supabase

Every adapter resolves the caller once and hands you `{ auth, db, supabase }`.
`auth.kind` is `user`, `none`, `secret`, `apiKey` or `invalid`. For sessions, claims
and the OAuth client or agent behind a token, see the `better-supabase-auth`
skill.

## Workflow: add an endpoint

1. Pick the adapter for the runtime (table below). Setup code for each is in
   [references/adapters.md](references/adapters.md).
2. Decide who may call it with `allow`, and which scopes a delegated token
   needs with `scopes` (see below).
3. Use `db` from the handler context and return its `Result`, a plain value
   or a `Response`.
4. For a table exposed as REST, prefer `bsb.resource(...)` over hand-written
   routes, and regenerate `openapi.json` with `better-supabase spec emit openapi`.
5. Add an API test that calls the endpoint as a user and as another tenant,
   and with a delegated token that lacks the scope (the
   `better-supabase-testing` skill).

Done when the endpoint rejects callers outside `allow` and tokens without its
`scopes`, errors come back as Problem Details (no hand-built error JSON), and
`spec emit openapi --check` passes if the project has an OpenAPI file.

## Who gets in

`allow` defaults to `['user']`. Use `['user', 'anon']` for public endpoints
and `['service']` for machine callers. Rejected callers get a 401 with a
`WWW-Authenticate` header, or a 403, as Problem Details.

`scopes` limits what a delegated token may do: a token from the Supabase
OAuth server (`client_id` and `scope`) or one exchanged for an agent (an
RFC 8693 `act` chain). The guard options of `bsb.route`, `bsb.action`,
`bsb.handler` (edge) and `bsb.middleware` (Hono, oRPC) take it, next to
`allow`:

```ts
export const GET = bsb.route(
  (request, { db }) => db.customers.list({ limit: 20 }),
  { scopes: ["customers:read"] },
);
```

With `.claims(schema)` on the definition, `auth.claims` is typed in every
adapter (`c.var.auth`, `context.auth`, the edge handler's `auth`, MCP's
`ctx.auth`). Read roles from it; don't parse the claims again.

A token without the scope gets a 403 with an `insufficient_scope`
challenge. The user's own session holds no `client_id` or `act`, so `scopes`
never limits it. RLS still decides the rows: the token's `sub` is the user.

## Adapters

| Where                                           | Setup                                                                                                   | Handler                                                                                    |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Next.js                                         | `createNext(betterSupabase)` in `lib/supabase/server.ts`                                                | `bsb.route((req, { db }) => ...)`, `bsb.action({ input: schema }, (input, { db }) => ...)` |
| Hono                                            | `createHono(betterSupabase)`, `.use('/api/*', bsb.middleware())`                                        | `c.var.db`; `bsb.resource('customers', {...})` for REST                                    |
| oRPC                                            | `createOrpc(betterSupabase)`, `base.use(bsb.middleware())`                                              | `bsb.unwrap(context.db.customers.list(...))`                                               |
| Expo Router                                     | `createExpo(betterSupabase)`, `+middleware.ts` with `bsb.middleware()`                                  | `export const loader = bsb.loader(({ db }) => ...)`, `bsb.handler(...)` in `+api.ts`       |
| Edge Functions                                  | `createEdge(betterSupabase, { cors: true })`                                                            | `Deno.serve(bsb.handler((req, { db }) => ...))`                                            |
| MCP                                             | `createMcp(betterSupabase, { name, version, resources })`                                               | `.tool({ name, input, run: (args, { db }) => ... })`                                       |
| Node, Express, Fastify, Koa                     | `toNodeHandler`, `toExpress`, `toFastify`, `toKoa` from `better-supabase/node`                          | `res.locals.db`, `request.locals.db`, `ctx.state.db`; `guard`, `fastifyGuard`, `koaGuard`  |
| NestJS                                          | `toNestMiddleware(entries)` from `better-supabase/nestjs`                                               | `@Ctx("db") db`, `@UseGuards(guard({ roles }))`, `@UseFilters(problemFilter())`            |
| Astro                                           | `createAstro(betterSupabase)`, `export const onRequest = bsb.onRequest`                                 | `bsb.locals(Astro).db`, `bsb.guard(Astro, options)`, `bsb.action(...)`                     |
| SolidStart                                      | `createSolidStart(betterSupabase, { getRequestEvent })`, `createMiddleware(bsb.middleware)`             | `await bsb.require()` in a `"use server"` query, `bsb.action(...)`                         |
| Nuxt, Nitro 2                                   | the `better-supabase/nuxt` module, or `toH3V1(entries)` from `better-supabase/h3/v1`                    | `event.context.db`, `guard(options)`                                                       |
| H3 2, Nitro 3                                   | `toH3(entries)` from `better-supabase/h3`                                                               | `event.context.db`, `guard(options)`                                                       |
| TanStack Start, SvelteKit, React Router, Elysia | `withBetterSupabase(server)` in a bridge: `toTanStackStart`, `toSvelteKit`, `toReactRouter`, `toElysia` | the framework's context (`context.db`, `locals.db`, `context.get(key).db`)                 |

Next.js, Hono, Expo Router, SvelteKit, TanStack Start and React Router are supported adapters; Edge Functions, Node, NestJS, Astro, SolidStart, Nuxt, H3 and Elysia are community adapters with a smoke test, so prefer a supported one for a new app ([adapter tiers](https://bettersupabase.com/docs/frameworks#adapter-tiers)).

Never use `@supabase/server/adapters/*` (deprecated, removed 2026-12-01).

Don't build error JSON by hand; errors become Problem Details.

## REST resources

`defineResource` / `bsb.resource(table, { operations, list, input })` gives you
list, get, create, update and delete, with validation and paging (`{ items, page }`).
`createOpenApi(betterSupabase, { resources })` describes the same routes, and
`better-supabase spec emit openapi --check` keeps `openapi.json` in sync.
Each resource also serves `POST /<table>/page`, `/count`, `/aggregate` and
`/upsert` with the repository method's arguments as the body.

For one API over every table and block instance, use
`defineApi(betterSupabase, { info, basePath })` from `better-supabase/spec`
and serve it with `bsb.router(api, { meta: openapi })` from `createOrpc`.
Without `resources` and `blocks` it publishes everything; a map publishes
only the keys it names. Block methods are `POST /<instance>/<method>`.

Pass `pagination: "cursor"` to a resource, `defineListQuery` or an MCP table
for lists that clients read page by page: the list takes `after` instead of
`page`, returns `nextCursor` and `hasMore`, and `size` stays capped by
`maxPageSize`. The OpenAPI document and the JSON Schema describe the cursor.

## MCP servers

- Tools run as the calling user, so RLS applies to every call.
- A table in `resources` gets only `_list` and `_get`; name writes in its `operations`, or set `tableOperations: "all"`. Results are cut at `resultBudget` (32,768 bytes) and wrapped as untrusted data; `untrusted: false` on a tool turns that off.
- `authorize(ctx, tool, args)` refuses a call (`{ allowed: false, reason, scopes }`; with `scopes` it is a 403 `insufficient_scope`). `visible(ctx, tool)` hides tools from `tools/list`. Put a permission or a label in a tool's `meta`; clients never see it.
- `scopes` on `createMcp` only advertises scopes. Refuse calls in `authorize`, reading `toSession(ctx.auth).delegation?.scopes`.
- Set `allowedOrigins` and `allowedHosts` (every host the server answers on, previews and local included) against DNS rebinding, and `resourceDocumentation` to a page that explains how to connect.
- On the official MCP SDK, keep its `McpServer`: `createMcpAuth(betterSupabase, { resource })` from `better-supabase/mcp/sdk` verifies the token and serves the metadata (`auth.serve(createMcpHandler(factory))`), and `withBetterSupabaseMcp(server, auth)` decides each call through the `authorizer` of `createMcpAuth` and gives every `registerTool` callback `db`, `auth` and `bsb`. Each tool names a `permission`, or `null` when it is public. With a permission library that wraps `McpServer`, wrap with it first, then `withBetterSupabaseMcp(server, auth, { permissions: "server" })`.
- A destructive tool waits for a person: let the authorizer answer `approval-required` and set `approval: { elicitation: { url, secret } }`, which sends the user to your approval page and resumes the call with a signed `requestState`.

## AI chat

Store chats with `createAiChat` from `better-supabase/blocks/ai-chat` and
serve them with `createAssistant` from `better-supabase/ai-sdk/chat`. Never
write assistant messages from the client. Routes, the client hook, durable
chats, tenant keys, the model cache and spend metering are in
[references/ai-chat.md](references/ai-chat.md).

## AI blocks, agents and bots

Knowledge, memory, stored agents, MCP connectors, scheduled AI tasks, the AI
SDK helpers (`better-supabase/ai-sdk/agents`, `/mcp`, `/embeddings`,
`/memory`, `/files`, `/batches`), eve and Chat SDK bots are in
[references/ai.md](references/ai.md).

## Streams, credentials and the Workflow World

Resumable output (`better-supabase/streams`, `/streams/redis`), third-party
tokens behind a `credential_ref` (`better-supabase/credentials`,
`/vercel-connect`) and the Node-only Workflow World
(`better-supabase/workflow-sdk/world`) are in
[references/streams-credentials.md](references/streams-credentials.md).

## Native and offline apps

For Expo and React Native, follow [references/expo.md](references/expo.md):
server loaders for the web, `better-supabase/client/native` on the device.
To read and write offline, run the same repositories on a PowerSync database
and upload through `bsb.db`, as in [references/powersync.md](references/powersync.md).
Care apps (progress notes, vital signs, medication rounds) upload through
block routes instead: see [references/care-sync.md](references/care-sync.md).

## Background work and SaaS blocks

Use the queue block (`createQueue`) for work that leaves the request,
`createIdempotency` for POST endpoints that clients retry,
`createWebhookInbox` for incoming webhooks and pg_cron purge functions for
cleanup. Setup, uploads and audit are in
[references/background.md](references/background.md).

Support sessions, teams, profiles, the outbox, notifications, the inbox,
outgoing webhooks, API keys, settings, workflows and automations are in
[references/saas-blocks.md](references/saas-blocks.md).

Done when a failing job is retried and then archived after `maxAttempts`,
a replayed webhook or POST doesn't run twice, and each block table has a purge
schedule.

## Direct Postgres on the server

- `createPostgres()` opens a pool; `createPostgres({ pool })` runs on an existing `pg.Pool`. `asUser` and `anon` transactions get Supabase's role timeouts (8 s and 3 s); `statementTimeout` takes a number or `{ admin, authenticated, anon }`.
- `create` and `upsert` with an array split inserts past 65,535 bind parameters into several statements in one transaction, so large batches don't need manual chunking.
- In serverless functions, connect through the transaction pooler (port 6543), not a direct connection.

## Edge Functions

- Pass `waitUntil: (p) => EdgeRuntime.waitUntil(p)` to `createEdge`; it only works under the `per_worker` policy, and a worker stops at half of its wall clock limit, so finish background work inside half the limit or move it to the queue block.
- Measure cold starts from an eszip (`edge-runtime bundle`), never from a TypeScript folder, which transpiles on every worker start (2.2 s at 5 MB against 59 ms). Budget about 23 MB per isolate with supabase-js, and test CPU limits on Linux; macOS doesn't enforce them (`https://bettersupabase.com/docs/frameworks/edge.md#runtime-budgets`).

## Testing

Sign tokens with `signLocalJwt` or `asUser` from `better-supabase/testing`;
the adapter verifies them against the local JWKS. See the `better-supabase-testing` skill.

Docs: https://bettersupabase.com/docs/frameworks.md lists every adapter;
each has a page such as https://bettersupabase.com/docs/frameworks/hono.md,
https://bettersupabase.com/docs/frontend/powersync.md,
https://bettersupabase.com/docs/blocks/queue.md,
https://bettersupabase.com/docs/ai-sdk/chat.md,
https://bettersupabase.com/docs/ai-sdk/workflow.md and
https://bettersupabase.com/docs/auth/postgres.md.
