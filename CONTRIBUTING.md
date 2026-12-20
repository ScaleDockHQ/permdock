# Contributing

Thanks for contributing to PermDock. This repository is a pnpm 12 + Turborepo monorepo. Public API changes start as an RFC-lite issue; accepted RFCs update the owning concept page. Maintainer rules live in [`AGENTS.md`](./AGENTS.md) and the topic rules it indexes in [`.agents/rules`](./.agents/rules).

## Requirements

- Node.js 26 or later (what CI runs)
- pnpm 12.18.0: `devEngines` in the root `package.json` fails any other version
- TypeScript 7 comes from the workspace catalog; nothing to install globally

For [TypeScript upgrades](./docs/agents/typescript-7-1.md), update the default catalog and `oxlint-tsgolint` together. Leave the `ts59` and `ts6` compatibility pins unchanged.

npm and Yarn are not supported. On Node.js 26, enable pnpm with Corepack:

```bash
corepack enable
corepack prepare pnpm@12.18.0 --activate
```

Node.js 25 and later no longer bundle Corepack. Install pnpm with its standalone script instead:

```bash
curl -fsSL https://get.pnpm.io/install.sh | env PNPM_VERSION=12.18.0 sh -
```

## Setup

```bash
pnpm install
pnpm run check
```

`pnpm install` runs `lefthook install` via the `prepare` script so Git hooks are set up locally. Pre-commit formats and lints the staged files; pre-push runs `pnpm run boundaries` and the affected static gates of `pnpm run check:affected` (`lint:root`, `lint`, `typecheck`, `typecheck:tooling`, `test:scripts`, `gen:check`, `size`, `knip`, `docs:drift`, `openapi:check`, `suppressions:check`, `audit:high`). Run `pnpm run agent:check --plan` to preview the workspaces, guides, checks and prerequisites for your diff, or `pnpm run agent:check` to run the fast local subset. A pull request runs the tests its diff reaches; `main` and the nightly run run everything.

Useful scripts:

| Command                       | What it does                                                                                             |
| ----------------------------- | -------------------------------------------------------------------------------------------------------- |
| `pnpm run agent:check`        | Fast local check for changed paths (`--plan` for read-only impact plan)                                  |
| `pnpm run check:affected`     | Pre-push static gate against `origin/main`                                                               |
| `pnpm run verify`             | Every CI gate except integration and runtimes; Docker for `gen:check:database`, `doctor` and `rls-bench` |
| `pnpm run check:publish`      | publint on publishable packages                                                                          |
| `pnpm run format`             | Format with Oxfmt                                                                                        |
| `pnpm run lint`               | Lint with Oxlint                                                                                         |
| `pnpm run fix`                | Format, then apply Oxlint fixes                                                                          |
| `pnpm run suppressions:check` | Lint suppression and `@ts-expect-error` budget ratchet                                                   |
| `pnpm run dev:portless`       | Marketing and docs at `https://permdock.localhost`                                                       |
| `pnpm run build`              | `turbo run build`                                                                                        |
| `pnpm run test`               | `turbo run test`                                                                                         |
| `pnpm run test:changed`       | The unit test files your diff reaches                                                                    |
| `pnpm run typecheck`          | `turbo run typecheck`                                                                                    |
| `pnpm changeset`              | Add a changeset for a user-visible change                                                                |

## Adding a workspace

Every package and app extends the shared configuration instead of copying it:

- `tsconfig.json`: `"extends": "@permdock/typescript-config/library.json"` (packages), `react-library.json` (packages with `.tsx` entries) or `next.json` (Next.js apps). Add `"@permdock/typescript-config": "workspace:*"` to `devDependencies` and a `"typecheck": "tsc --noEmit"` script so `turbo run typecheck` picks it up.
- `oxlint.config.ts`: extend the presets exported by the root `oxlint.config.ts` that apply (import it with a `// @boundaries-ignore <reason>` comment) (`core` always, plus `react`, `node`, `library`, `test` or `example`), and add a `"lint": "oxlint --disable-nested-config"` script so `turbo run lint` picks it up. Formatting runs once from the root.
- `turbo.json`: `"extends": ["//"]` and a `tags` entry (`library`, `app`, `example`, `test`, `config` or `ui`) so `pnpm boundaries` checks its dependencies.

## Commits

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/). Lefthook runs commitlint on `commit-msg`.

Allowed types: `feat`, `fix`, `docs`, `chore`, `ci`, `refactor`, `test`, `perf`, `style`, `revert`. The subject is lower-case. The header has no length limit.

```
feat: add membership source interface
docs: clarify fail-closed invariants
```

## Pull requests

- Open an [RFC issue](https://github.com/ScaleDockHQ/PermDock/issues/new?template=rfc.yml) before changing exported identifiers, wire formats, or CLI flags.
- Every user-visible change needs a changeset (`pnpm changeset`).
- Adapter work follows [`.agents/rules/change-checklist.mdc`](./.agents/rules/change-checklist.mdc): docs page, `meta.json`, skill reference, example app, tests.
- The PR description follows the template: What ships, Verify, Checklist.
- Docs pages are Fumadocs MDX: frontmatter `title` and `description`, no `# h1`, and new pages must be listed in that folder's `meta.json`.

## Agent workflow

Coding agents follow [`.agents/rules/git-workflow.mdc`](./.agents/rules/git-workflow.mdc):

- One branch and one pull request per chat or plan. Follow-ups and review fixes go onto the same branch.
- The branch is `<type>/<short-topic>` from `origin/main`, where `<type>` is a commitlint type.
- Run `pnpm run check:affected` and `pnpm run agent:check` locally (and `pnpm run verify` before the first push when Docker is available), then open a normal pull request with `gh pr create --base main`, never a draft.
- A changeset is `.changeset/<kebab-name>.md` with front matter `"permdock": minor` (or `patch`, `major`) followed by one or two sentences in user terms.
- Pull request CI runs the test files its diff reaches without coverage; `main` and nightly runs execute the full suite and the 90% coverage floor (add the `ci:full` label to run them on a PR). `CI` is the required check and runs on every merge queue entry; a selection miss on `main` blocks `release.yml`.
- An agent never pushes to `main`, never merges without being asked, and never discards uncommitted work it did not make. Before merging on request, verify required status checks exist via `gh api repos/{owner}/{repo}/rules/branches/main` or `gh api repos/{owner}/{repo}/branches/main/protection` (report the gap if neither exists), then use `gh pr merge --squash` to enter the merge queue.

## Code of conduct

This project follows the [Contributor Covenant](./CODE_OF_CONDUCT.md).

## Security

Do not open public issues for vulnerabilities. See [`SECURITY.md`](./SECURITY.md).

- `https://permdock.com/.well-known/security.txt` (RFC 9116) points at the same reporting channel and policy. It is generated by `apps/marketing/app/.well-known/security.txt/route.ts`; change the channel there and in `SECURITY.md` together.
- Each release attaches a CycloneDX SBOM of `permdock`'s production dependencies, `permdock-<version>.cdx.json`, to its GitHub release. `pnpm --filter permdock sbom --sbom-format cyclonedx --prod` prints the same document locally.
