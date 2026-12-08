# 0101. The docs playground evaluates in the browser and generates helper SQL in a bounded route

- Status: accepted
- Date: 2026-12-08

## Context

The docs site gets a playground at `/docs/playground`: an editable PermDock definition on the left and, on the right, the generated policies and helper SQL, the grant keys and each persona's access, updated as the definition changes. The input is text from anyone on the internet, so it must never reach `eval` or `new Function`, and the answers must come from PermDock's own public code rather than a second implementation.

The definition is JSON. `apps/docs/lib/playground/json.ts` parses it with a span for every value, refuses `__proto__`, `constructor`, `prototype` and duplicate keys, and stops at 32,768 characters, 12 levels of nesting and 4,000 values. `definition.ts` validates the shape with Valibot. `build.ts` rebuilds the policy with `definePermissions`, `defineRoles`, `allow`, `deny` and `definePolicy` from `permdock`, the table policies with the `permdock/rls` builder and its presets, and each persona's answer with `getPermDockSync(...).can()`, the evaluator `permdock rls verify` uses for its personas. Conditions are a closed table of operators (`and`, `or`, `not`, `eq` and the other comparisons, `oneOf`, `isNull`, `isUser`, `member`, `permitted`, `has`, `always`) mapped onto the builder's typed clause helpers, so no input string is ever run as code.

The helper functions, their grants and the `role_permissions` seeds come from the CLI's RLS generator (`permdock generate --only rls`). That generator runs in memory with `write: false`, but its module graph imports `node:fs`, `node:path` and `node:util`, and its entry reaches the CLI command table.

Measured on this branch (esbuild, minified, gzip level 9):

| Bundle                                                                             | Raw                                                       | Gzip   |
| ---------------------------------------------------------------------------------- | --------------------------------------------------------- | ------ |
| `permdock` and `permdock/rls` as the playground imports them, browser build        | 200 KB                                                    | 61 KB  |
| `generateRlsSql` from `permdock/cli`, Node build                                   | 403 KB                                                    | 112 KB |
| `generateRlsSql` from `permdock/cli`, browser build                                | fails: `node:fs`, `node:path`, `node:util` do not resolve |        |
| Initial JavaScript of `/docs/playground` beyond a regular docs page (`next build`) | 523 KB                                                    | 168 KB |

The last row includes the editor, Valibot, the Shiki core with the SQL grammar and two themes, and PermDock itself. `permdock/cli` grows by 2.9 KB gzip for the new `generateRlsSql` export.

## Decision

- Parsing, validation, the policy build, the `permdock/rls` policies, the builder's own clause checks and the persona matrix run in the browser, on every edit, from `permdock` and `permdock/rls`. Diagnostics carry the line, column and path of the value they are about.
- The helper SQL, seeds and grant keys come from `POST /docs/api/playground` (`apps/docs/app/docs/api/playground/route.ts`). The body is the definition as `text/plain`, at most 131,072 bytes, read as a stream and cut off at the limit (413), refused as anything but `text/plain` (415) or invalid UTF-8 (400). Errors are RFC 9457 problem documents, and answers are `no-store`. The route runs the same read and build as the browser, then `generateRlsSql` from `permdock/cli`. The generator reads no file, database or network, and the route passes it no path, connection or secret.
- `permdock/cli` exports `generateRlsSql(policy, options)`, the in-memory form of `permdock generate --only rls --target sql`: the full text, the policies, helpers and seeds apart, the grant keys and the warnings, or the refusal the CLI exits 2 with.
- The route loads `permdock/cli` with a `turbopackIgnore` dynamic import, and `outputFileTracingIncludes` in `apps/docs/next.config.ts` copies the package's `dist` for that route. Turbopack cannot bundle the CLI entry: the command table's dynamic imports reach `generate --watch`, whose worker file is referenced by a `new URL` that does not exist next to the chunk, and the cloud login, which loads the native `@napi-rs/keyring` module.
- The share link holds the definition in the `d` search parameter as deflate-raw and base64url, written and read only up to 8,000 characters, with inflation stopped at 98,304 bytes and a fatal UTF-8 decode. An unedited preset links as `?preset=<id>`.
- The route has no BotID check and no rate limit of its own. A request costs one bounded parse and one generator run: 29 ms warm and 163 ms cold for the largest definition the limits allow, measured in `tests/playground/sql.test.ts`. The route holds no state and no secret, and Vercel's platform limits apply.

## Consequences

The persona answers on the page are the in-process `can()` answers, and the page says so: nothing runs the SQL. `permdock rls verify` checks the same personas against a real database, and the page names it.

A definition is JSON, not TypeScript, so the playground covers the parts of PermDock that are data: resources with plain field types, roles, grants with conditions from the operator table, the six RLS presets and hand-written policies. Custom resolvers, relation edges, approvals and anything that needs a function are out of scope.

Revisit the route when the RLS generator's graph no longer imports Node built-ins and the CLI entry is bundle-clean: the SQL could then run in the browser and the route could go. Since `DOCS_BASE` moved to `src/cli/core/docs-base.ts`, the generator's own graph (`src/cli/rls-sql.ts`) no longer reaches the command table (`tests/package/cli-command-table.test.ts`) and imports only `node:async_hooks`, `node:crypto` and `node:path`. esbuild bundles `generateRlsSql` from `permdock/cli` by tree shaking, but a Turbopack build of this app with a static import still walks the whole `permdock/cli` entry, through the generate watch loader, and fails. So the `turbopackIgnore` import and `outputFileTracingIncludes` stay until a narrow `permdock/cli/rls-sql` entry exists; with that entry the route can import the generator statically. Revisit the missing rate limit if the route's function time shows up in the docs project's usage.

## Alternatives considered

- Evaluate a TypeScript policy file with `new Function` or `eval`, with diagnostics off: rejected by the plan, and it would run visitors' code on the page and the server.
- Run the whole evaluation on the server: every keystroke would wait on a network round trip, and the persona matrix and builder checks need nothing the browser lacks.
- Bundle the generator for the browser with Node built-in shims: 112 KB more gzip on top of the 168 KB the page already loads, with shims for `node:fs` that the generator never calls with `write: false`, and the CLI graph does not bundle at all today.
- A new `permdock/cli/rls-sql` entry with only the generator: its graph still reaches the CLI command table through `src/cli/core/output.ts`, which imports `DOCS_BASE` from `src/cli/core/manifest.ts`; fixing that touches CLI modules and the doctor entry list this round does not own.
- `serverExternalPackages: ["permdock"]`: Next applies it to packages under `node_modules` only, and the workspace link resolves to `packages/permdock`.
