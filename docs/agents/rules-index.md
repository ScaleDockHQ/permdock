# Rules index and change checklist

Topic rules live in `.agents/rules/*.mdc`. Cursor loads them through `.cursor/rules` and Claude Code through `.claude/rules/<name>.md`. Always-on rules load in every session; scoped rules load for files matching their `globs` / `paths`.

## Rule index

| Rule                                   | Scope                                                                              | Covers                                                    |
| -------------------------------------- | ---------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `architecture.mdc`                     | `packages/**`, `apps/**`, `tests/**`, `scripts/**`                                 | Layout, boundary tags, adapter kits, code rules           |
| `git-workflow.mdc`                     | Always on                                                                          | Branching, commits, PR workflow, CI and merge queue       |
| `writing.mdc`                          | Always on                                                                          | Prose in docs, skills, changesets, comments, commits, PRs |
| `source-map.mdc`                       | `packages/permdock/**`                                                             | Folder map and a traced call                              |
| `invariants.mdc`                       | `packages/permdock/src`, `skills`, `tests`, `apps/examples`                        | Full text of the 15 runtime and security invariants       |
| `naming.mdc`                           | `packages/permdock/src`, `skills`, `apps/docs/content/docs`                        | Public names, options, flags, denial reasons, wire fields |
| `naming-supabase.mdc`                  | `supabase`, `better-supabase`, `cli/rls`, `cli/sql`                                | Supabase and RLS naming                                   |
| `naming-approvals.mdc`                 | `approvals`, `jwt`, `cloud`, `ssf`, `scim`, `server`, events                       | Approvals, credentials and server naming                  |
| `naming-cli.mdc`                       | `cli`, `openapi`, CLI docs                                                         | CLI commands, flags and generated output naming           |
| `naming-adapters.mdc`                  | UI and agent adapters                                                              | UI and agent adapter naming                               |
| `cli.mdc`                              | `packages/permdock/src/cli`, `tests/cli`                                           | Manifest, effects, envelope, agents                       |
| `change-checklist.mdc`                 | `packages/permdock/src`, `skills`, `docs`, `examples`                              | Full per-surface checklist before opening a PR            |
| `docs.mdc`                             | `apps/docs/content/docs`                                                           | Fumadocs MDX rules and linking                            |
| `testing.mdc`                          | `tests`, `src/testing`, `apps/examples`                                            | Writing tests, runners, fixtures and examples             |
| `deployment.mdc`                       | `apps/marketing`, `apps/docs`, `packages/{ui,next-config}`, `vercel.json`          | App routing and deployment                                |
| `local-dev-portless-agent-browser.mdc` | Apps, `packages/ui`, `packages/next-config`                                        | Running and checking apps locally                         |
| `skills.mdc`                           | `packages/permdock/skills`, `.claude-plugin`, `skills-lock.json`, `.agents/skills` | Shipped consumer skills and vendored maintainer skills    |
| `reui.mdc`                             | `apps/docs`, `apps/marketing`, `packages/ui`                                       | ReUI design rules                                         |

Adding a rule requires `description`, `globs` and `alwaysApply` (Cursor) frontmatter, plus `paths` (Claude Code) unless always on, a row here, and a `.claude/rules/<name>.md` symlink.

## When you change X, also update Y

| Change                         | Also update                                                                                         |
| ------------------------------ | --------------------------------------------------------------------------------------------------- |
| Env key                        | The app's `env.ts`, `.env.example`, the task `env` in `turbo.json`, Vercel                          |
| Route                          | The app's `sitemap.ts`, `.agents/rules/deployment.mdc`, a `redirects()` entry for a moved URL       |
| UI primitive                   | `packages/ui` through the shadcn CLI; `DESIGN.md` for a new token or pattern                        |
| Dependency                     | Catalog pin and "Pre-release pins" (`docs/agents/pnpm-catalog.md`)                                  |
| `typescript` bump              | `oxlint-tsgolint` in the same commit                                                                |
| Next.js bump                   | Run `next dev` per Next.js app; commit the refreshed `AGENTS.md` block                              |
| Package version                | `server.json`                                                                                       |
| File move                      | Knip entries (`knip.mts`), the `docs:drift` paths                                                   |
| Rename                         | The docs Naming page (`getting-started/naming.mdx`), `docs:drift`, the changeset's old-to-new table |
| Perf-sensitive change          | Bundle, type and CLI-startup baselines, with before and after numbers in the commit                 |
| User-visible change            | A changeset (`pnpm changeset`); the owning docs page                                                |
| Exception to the repo standard | A record in `docs/decisions`, indexed in `docs/decisions/README.md`                                 |
| `permdock`, docs or examples   | The matching rows in `.agents/rules/change-checklist.mdc`                                           |
