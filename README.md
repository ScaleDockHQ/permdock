# PermDock

Typed permissions for TypeScript apps, APIs, databases and AI agents: one definition and one decision object, checked in the UI, the API, SQL, Postgres RLS and agent tool approvals.

[![npm](https://img.shields.io/npm/v/permdock?label=permdock)](https://www.npmjs.com/package/permdock)
[![CI](https://img.shields.io/github/actions/workflow/status/ScaleDockHQ/PermDock/ci.yml?label=CI)](https://github.com/ScaleDockHQ/PermDock/actions)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
![Node.js 26+](https://img.shields.io/badge/Node.js-26%2B-5fa04e.svg)
![TypeScript 7](https://img.shields.io/badge/TypeScript-7-3178c6.svg)
![pnpm 12](https://img.shields.io/badge/pnpm-12.18.0-f69220.svg)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](./CODE_OF_CONDUCT.md)

[**Docs**](https://permdock.com/docs) · [**npm package**](./packages/permdock/README.md) · [**Changelog**](./CHANGELOG.md) · [**Product brief**](./PRODUCT.md) · [**Roadmap**](./apps/docs/content/docs/roadmap.mdx) · [**Agent guide**](./AGENTS.md) · [**Contributing**](./CONTRIBUTING.md) · [**Report issue**](https://github.com/ScaleDockHQ/PermDock/issues)

`permdock` is on npm (`packages/permdock/package.json` holds the version): one package with core, every adapter, the `permdock` CLI and `permdock/testing`. Releases follow semver; the [roadmap](./apps/docs/content/docs/roadmap.mdx) says how versions are numbered.

```bash
pnpm add permdock
```

```ts
import { allow, getPermDock, definePolicy, principal, role } from "permdock";

const policy = definePolicy(
  { permissions, roles },
  {
    roles: [
      role(roles.member, [
        allow(permissions.post.read),
        allow(permissions.post.update, { where: { authorId: principal.id } }),
        allow(permissions.post.delete, { approval: "human" }),
      ]),
    ],
    subject: (user: User | null) => user && { id: user.id, roles: user.roles },
  },
);

const permdock = await getPermDock(policy, user);
permdock.decide(permissions.post.delete, post); // { outcome: 'approval-required', token, ... }
```

The [npm README](./packages/permdock/README.md) walks through every surface with code; the [docs](https://permdock.com/docs) are the full reference.

## Why PermDock

Permission logic in a typical TypeScript app lives in `if (user.role === 'admin')` checks in components, `'post:update'` strings in middleware, a hand-written client copy of the server rules, RLS policies nobody diffs against the app, and AI agents that call tools with no way to say "ask first". PermDock replaces them with one typed definition and one `Decision`.

- **Typed references.** `permissions.post.update` is a frozen object with a `key`, a `scope` and the resource's Standard Schema. A rename is a type error everywhere it is used, and the definition is the catalog.
- **Policy as data.** Roles are arrays of `allow` / `deny` grants with a portable condition AST that evaluates in the browser, filters arrays, compiles to Drizzle, Prisma and Kysely `where`, and generates Postgres RLS.
- **Three outcomes.** `granted`, `denied` or `approval-required`, with denial reasons, permitted alternatives and a replay-safe approval token. `explain()` names the grant or deny that decided it.
- **Agents as actors.** A subject carries the user and the agent acting for them. Policy delegations cap what an agent may do, and approvals take a quorum, stages and escalation.
- **Changes reviewed in CI.** `permdock diff` fails a pull request that takes access away, and `permdock rls verify` checks the database against `can()`.
- **Adoption in steps.** An app keeps its permission keys, SQL helpers, tokens and custom roles while it moves over ([existing apps](./apps/docs/content/docs/getting-started/existing-apps.mdx)).
- **Embedded.** Every decision runs in-process. PermDock Cloud is optional and never on the decision path.

## What ships

| Surface        | Entries                                                                                                              |
| -------------- | -------------------------------------------------------------------------------------------------------------------- |
| UI             | `permdock/react`, `react-native`, `vue`, `svelte`, `solid`                                                           |
| Full-stack     | `permdock/next`, `sveltekit`, `astro`, `solid-start`, `tanstack-start`                                               |
| HTTP and RPC   | `permdock/server`, `hono`, `h3`, `express`, `fastify`, `elysia`, `nest`, `node`, `trpc`, `orpc`, `terminal`          |
| Agents         | `permdock/agent`, `mcp`, `ai-sdk`, `claude-agent`, `eve`, `openai`, `webmcp`, `a2a`, `ag-ui`                         |
| Automations    | `permdock/workflow`, `workflow-sdk`                                                                                  |
| Messaging      | `permdock/delivery`, `resend`, `chat`, `chat-sdk`                                                                    |
| Decision plane | `permdock/authzen`, `approvals`, `cloud`, `scim`, `ssf`, `openapi`, `otel`, `pdp`                                    |
| Data           | `permdock/drizzle`, `prisma`, `kysely`, `permdock generate --only rls`, and `permdock rls import / verify / migrate` |
| Auth providers | `permdock/jwt`, `supabase`, `supabase/middleware`, `better-supabase`, `better-auth`, `clerk`, `convex`               |
| CLI            | `permdock collect`, `catalog`, `diff`, `usage`, `doctor`, `skills`, `openapi`, `rls`, `arazzo`, `cloud`, `supabase`  |
| Tooling        | `permdock/testing`, `permdock/next/plugin`, `permdock/unplugin`, the `permdock` and `permdock-*` agent skills        |

Every entry has a page under [`apps/docs/content/docs/adapters`](./apps/docs/content/docs/adapters/index.mdx) and, where it has a runtime, an app under [`apps/examples`](./apps/examples).

## For AI agents

- Consumers: `npx skills add ScaleDockHQ/PermDock` installs the `permdock` skill, `permdock-wire`, `permdock-audit` and the topic skills. Claude Code can add the marketplace in [`.claude-plugin/marketplace.json`](./.claude-plugin/marketplace.json) with `/plugin marketplace add ScaleDockHQ/permdock`.
- Maintainers: [`AGENTS.md`](./AGENTS.md) (imported by `CLAUDE.md`) is the entry point, and the topic rules in [`.agents/rules`](./.agents/rules) attach by path in Cursor and Claude Code.
- Every docs page is served as Markdown, with `llms.txt`, `llms-full.txt` and a public docs MCP server at `https://permdock.com/docs/mcp`. Read [For AI agents](./apps/docs/content/docs/for-ai-agents.mdx).

## Develop locally

### Prerequisites

- Node.js 26 or later (`.node-version` pins 26, which CI runs).
- pnpm 12.18.0 exactly: `devEngines` fails any other version.
- Docker or a native Postgres 16 and 17 for `pnpm test:integration` and `pnpm rls-bench`; Docker for the `next-better-supabase` example's `gen:check:database` and `doctor` tasks.
- Bun on `PATH`, only for `pnpm test:runtimes`.

### First run

```bash
git clone https://github.com/ScaleDockHQ/PermDock.git && cd PermDock
pnpm install        # also installs the lefthook git hooks
pnpm build          # tsdown builds packages/permdock; apps and tests import dist/
pnpm test           # vitest unit and type tests
vercel link         # once, maintainers only: links the Vercel project
pnpm env:pull       # maintainers only: writes .env.local from Vercel
pnpm dev:portless   # marketing and docs through Portless
```

No environment variables are needed for build, verify or test; `.env.example` lists the optional keys. `CONTRIBUTING.md` covers installing pnpm 12 when Corepack is unavailable.

### Local URLs

`pnpm dev:portless` runs both apps through [Portless](https://portless.sh), which serves named HTTPS URLs from a local proxy. The first run asks for `sudo` to bind port 443 and trust its local CA.

| App       | URL                                                                             |
| --------- | ------------------------------------------------------------------------------- |
| Marketing | `https://permdock.localhost`                                                    |
| Docs      | `https://permdock.localhost/docs` (served by `https://docs.permdock.localhost`) |
| Docs MCP  | `https://permdock.localhost/docs/mcp`                                           |

In a git worktree the branch is prefixed: `https://<branch>.permdock.localhost`. Without Portless, `pnpm dev:marketing` serves `http://localhost:3000` with docs on `:3001`.

## Common commands

| Command                                | What it does                                                                                                                                                                                                    |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pnpm build`                           | `turbo run build` (tsdown for `permdock`, `next build` for the apps)                                                                                                                                            |
| `pnpm check`                           | The fast gate: `format:check`, `lint` and `typecheck`                                                                                                                                                           |
| `pnpm verify`                          | Every CI gate: `format:check`, `lint:root` and `boundaries`, then cached `turbo run`s of the rest, `runtime:perf` last                                                                                          |
| `pnpm test`                            | Vitest unit and type tests across the workspace                                                                                                                                                                 |
| `pnpm test:integration`                | Postgres, Docker or native: RLS parity and providers                                                                                                                                                            |
| `pnpm test:runtimes`                   | The WinterTC app on Bun, Deno and workerd                                                                                                                                                                       |
| `pnpm rls-bench`                       | Plan shapes of the generated policies on the 1k scale fixture: index use, one helper call per statement, ceilings                                                                                               |
| `pnpm runtime:perf`                    | The quick runtime and token matrix against `scripts/runtime-perf.json`, failing 10% above it                                                                                                                    |
| `pnpm size`                            | Per-entry gzip; fails when an entry grows more than 1% past the record                                                                                                                                          |
| `pnpm typecheck:entries`               | Every published entry's declarations with `skipLibCheck: false` after `pnpm build`; `--typescript <version>` runs another TypeScript through `pnpm dlx`, and errors in other packages' declarations only report |
| `pnpm gen:check` / `pnpm run doctor`   | Generated catalogs and SQL are current; `permdock doctor` (and `better-supabase doctor`) in every example                                                                                                       |
| `pnpm check:publish`                   | publint on the published package                                                                                                                                                                                |
| `pnpm docs:drift`                      | Docs mention every doctor code and package entry; every page is in `meta.json`. CLI flags are checked against their pages by `packages/permdock/tests/cli/docs-flags.test.ts`                                   |
| `pnpm dev:portless`                    | Marketing and docs at the Portless URLs above, with `.env.development.local`, then `.env.local` loaded                                                                                                          |
| `pnpm dev:cleanup`                     | `portless prune`: stops dev servers orphaned by a crashed session. Yours to run: agents never prune the shared proxy                                                                                            |
| `pnpm dev:docs` / `pnpm dev:marketing` | Docs on `:3001`; marketing on `:3000` with `/docs` proxied                                                                                                                                                      |
| `pnpm env:pull`                        | `.env.local` from Vercel's development environment; `env:pull:production` writes `.env.production.local`                                                                                                        |
| `pnpm format` / `pnpm lint`            | Oxfmt over the whole repository; Oxlint per workspace                                                                                                                                                           |
| `pnpm fix`                             | `format`, then Oxlint with `--fix` at the root and in every workspace                                                                                                                                           |
| `pnpm knip`                            | Unused files, exports and dependencies                                                                                                                                                                          |
| `pnpm boundaries`                      | `turbo boundaries`: workspace dependency rules by tag                                                                                                                                                           |
| `pnpm audit:high`                      | `pnpm audit` failing on high and critical advisories                                                                                                                                                            |
| `pnpm openapi:generate`                | Refresh the vendored OpenAPI and Overlay schemas; `openapi:check` fails when they changed                                                                                                                       |
| `pnpm analyze`                         | `next analyze` for docs and marketing; not part of `verify`                                                                                                                                                     |
| `pnpm standards:fixtures`              | Refresh the upstream schemas and RFC vectors `packages/permdock/tests/standards` checks against                                                                                                                 |
| `pnpm changeset`                       | Record a user-visible change                                                                                                                                                                                    |

## Code standards

- Fifteen invariants (fail-closed, deny overrides allow, no string keys, frozen JSON leaves, zero runtime dependencies beyond `@standard-schema/spec`, authentication upstream, the Cloud optional, and more) are listed in [`AGENTS.md`](./AGENTS.md) and spelled out in [`.agents/rules/invariants.mdc`](./.agents/rules/invariants.mdc). A PR that breaks one is wrong.
- The naming convention is public API: every adapter exports `createPermDock`, every provider is `subjectFrom*`. See [`.agents/rules/naming.mdc`](./.agents/rules/naming.mdc) and the [naming page](./apps/docs/content/docs/getting-started/naming.mdx).
- TypeScript 7 in strict mode with `exactOptionalPropertyTypes`, `isolatedDeclarations` and `erasableSyntaxOnly`; presets in `packages/typescript-config`.
- Oxlint with type-aware rules and Oxfmt (double quotes, semicolons, width 80, sorted Tailwind classes, Markdown and MDX included); Ultracite presets plus the house rules in the root `oxlint.config.ts`.
- Exact dependency pins from the pnpm catalog, `trustPolicy: no-downgrade`, and a one-day minimum release age.
- Conventional commits, enforced by commitlint on `commit-msg`. Prose follows [`.agents/rules/writing.mdc`](./.agents/rules/writing.mdc).

## CI and release

- Maintainers [update TypeScript and `oxlint-tsgolint` together](./docs/agents/typescript-7-1.md). Dependabot skips routine updates for both because it can mistake a compatibility pin for the build compiler.
- `ci.yml` runs on pushes to `main`, nightly, on pull requests and on merge queue entries (`merge_group`), and ends in one `CI` job that is the required check. It calls `verify.yml` (the `static` job: format, lint, Knip, typecheck with the TypeScript 5.9 / 6 / 7 matrix, boundaries, `audit:high`, catalog, docs and OpenAPI drift, `permdock doctor`, bundle size, publish checks and the PR title; the `test` job: unit tests). A pull request runs the test files its diff reaches (`scripts/select-tests.ts`) without coverage, and the Turbo tasks of affected workspaces only. A push to `main`, the nightly run and a pull request labelled `ci:full` run every suite whole with a 90% coverage floor. A `changes` job decides the Perf, Integration, Runtimes and instant-spec jobs from `turbo query affected`. An `Entry types` job runs `scripts/check-entry-types.ts` under the catalog TypeScript and 7.1.0-beta on every run. `database.yml` runs the `next-better-supabase` stack against the catalog pin only. There are no end-to-end or browser tests: unit, integration, runtime, type and bundle tests cover the package. The instant specs are the one exception, and only when that example or `permdock` changed or the event is a push to `main` (`docs/decisions/0072-selected-tests-on-pull-requests.md`).
- `better-supabase-latest.yml` and `next-latest.yml` run nightly and on pull requests that touch their adapter. Each replaces the catalog pin with a range, so pnpm installs the newest better-supabase or Next.js release that `minimumReleaseAge` allows, then runs that adapter's tests and example. `next-latest.yml` runs `tests/next`, `tests/react`, `tests/client`, the example's typecheck and its instant specs. Neither is a required check.
- `release.yml` runs after CI succeeds on a push to `main`. It does not verify again. Pending changesets open a `chore: version packages` pull request (`pnpm version-packages` also updates the root `CHANGELOG.md`); merging it publishes `permdock` to npm with trusted publishing (OIDC and provenance, no npm token) once the `NPM_PUBLISH` repository variable is `true`. The publish stays in `release.yml`. A newer commit on `main` supersedes an older release run (`docs/decisions/0065-release-after-ci.md`).

## Deploy

The marketing and docs apps deploy as two Vercel Services of one project, declared in `vercel.json`, at `https://permdock.com`. Marketing owns `/` and docs owns `/docs` (with the docs MCP at `/docs/mcp`) and the `llms` routes on the same origin. Only `main` deploys (`git.deploymentEnabled`); other branches, including `changeset-release/*`, do not. Each service builds only when `turbo query affected` reports it changed. Functions run in `fra1`, and Ask AI reaches the AI Gateway through Vercel OIDC, with no API key. Route ownership and the build commands are in [`.agents/rules/deployment.mdc`](./.agents/rules/deployment.mdc); the exceptions to the repo standard are in [`docs/decisions`](./docs/decisions/README.md).

## Contributing

Read [`CONTRIBUTING.md`](./CONTRIBUTING.md). Public API changes start as an RFC issue. Every user-visible change has a changeset, and every adapter ships with a docs page, a skill reference, an example app and tests ([change checklist](./.agents/rules/change-checklist.mdc)). This project follows the [Contributor Covenant](./CODE_OF_CONDUCT.md).

## Monorepo map

### Packages

| Path                                                         | Contents                                                                                                                                                                                                 |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`packages/permdock`](./packages/permdock)                   | npm `permdock`: `src/core`, `src/conditions`, one folder per adapter, `src/cli` (the `permdock` bin), `src/testing` (`permdock/testing`), JSON schemas, the OpenAPI lint ruleset and the consumer skills |
| [`packages/typescript-config`](./packages/typescript-config) | Private tsconfig presets: `base`, `library`, `react-library`, `next`                                                                                                                                     |
| [`packages/next-config`](./packages/next-config)             | Private `createNextConfig()`: security headers, dev origins, Sentry options                                                                                                                              |
| [`packages/ui`](./packages/ui)                               | Private vendored shadcn/ui, ReUI and AI Elements components, one export per file                                                                                                                         |

### Apps

| Path                                 | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`apps/docs`](./apps/docs)           | Fumadocs on Next.js 16.5; content in `apps/docs/content/docs`; served at `/docs`                                                                                                                                                                                                                                                                                                                                                                                    |
| [`apps/marketing`](./apps/marketing) | Next.js 16.5 marketing site; served at `/`                                                                                                                                                                                                                                                                                                                                                                                                                          |
| [`apps/examples`](./apps/examples)   | One app per adapter: `next`, `next-better-supabase`, `vite-better-supabase`, `react-vite`, `react-router`, `expo`, `vue`, `svelte`, `solid`, `hono`, `express`, `fastify`, `elysia`, `nest`, `terminal`, `trpc`, `orpc`, `mcp-server`, `ai-sdk-agent`, `claude-agent`, `eve-agent`, `openai-agent`, `webmcp`, `a2a-agent`, `ag-ui`, `authzen-pdp`, `scim`, `supabase-rls`, `supabase-middleware`, `drizzle`, `prisma`, `better-auth`, `clerk`, `convex`, `monorepo` |

### Tests

| Path                                       | Contents                                                                     |
| ------------------------------------------ | ---------------------------------------------------------------------------- |
| [`tests/integration`](./tests/integration) | Postgres via testcontainers: RLS parity, providers and the adoption fixtures |
| [`tests/runtimes`](./tests/runtimes)       | Bun, Deno and workerd                                                        |
| [`tests/types`](./tests/types)             | The public types under TypeScript 5.9, 6 and 7                               |
| [`tests/bundle`](./tests/bundle)           | Per-entry size baseline and client-entry assertions                          |

## Architecture at a glance

```mermaid
flowchart LR
  defs["permissions.ts<br/>definePermissions"] --> policy["policy.ts<br/>definePolicy, roles, grants"]
  subject["subjectFrom*<br/>verified session or token"] --> instance
  policy --> instance["getPermDock<br/>frozen, request-scoped"]
  instance --> decision["Decision<br/>granted / denied / approval-required"]
  decision --> ui["UI snapshot<br/>Protected, hooks"]
  decision --> http["HTTP and RPC guards<br/>Problem Details"]
  decision --> agents["Agent tools<br/>approvals, refusals"]
  instance --> where["where / RLS<br/>Drizzle, Prisma, Kysely, Postgres"]
```

- Definitions are importable everywhere, including client bundles; policies and closures stay on the server.
- A request builds one frozen `PermDock` from the policy and a verified subject. Adapters translate its `Decision` into their surface.
- The same portable conditions compile to SQL and RLS, and `permdock rls verify` checks the database against `can()`.
- Stores, sinks and sources (`ApprovalStore`, `DecisionSink`, `SnapshotSource`, `MembershipSource`) are interfaces with in-process defaults; PermDock Cloud is one implementation.

## Further reading

- [Docs index](./apps/docs/content/docs/index.mdx), [installation](./apps/docs/content/docs/getting-started/installation.mdx), [quick start](./apps/docs/content/docs/getting-started/quick-start.mdx) and [existing apps](./apps/docs/content/docs/getting-started/existing-apps.mdx).
- [Concepts](./apps/docs/content/docs/concepts), [adapters](./apps/docs/content/docs/adapters), [CLI](./apps/docs/content/docs/cli), [standards](./apps/docs/content/docs/standards) and [security](./apps/docs/content/docs/security).
- [Threat model](./apps/docs/content/docs/security/threat-model.mdx) and [comparison](./apps/docs/content/docs/comparison.mdx).
- [`PRODUCT.md`](./PRODUCT.md), [`DESIGN.md`](./DESIGN.md), the [roadmap](./apps/docs/content/docs/roadmap.mdx) and the [decision records](./docs/decisions/README.md).

## Security

Report vulnerabilities privately; see [`SECURITY.md`](./SECURITY.md). Do not open public issues for security reports.

## License

[MIT](./LICENSE) © 2026 ScaleDockHQ
