# 0069. Staged lint on commit, affected gate on push

- Status: accepted
- Date: 2026-11-12
- Supersedes: the pre-commit part of 0049

## Context

0049 ran the affected lint and typecheck gate on every commit. Measured over 30 days of agent transcripts in this repository:

- 1,690 `git commit` calls, a median of 8.5 per session.
- 350 commits skipped the hooks (`LEFTHOOK_EXCLUDE`, `LEFTHOOK=0`, `--no-verify`) in 53 sessions. Stated reasons: lint and typecheck failures in files another agent was editing.
- The gate takes 16 to 24 s cold. One changed file in `packages/permdock/src` selects 114 tasks.
- `oxlint` on five files takes 0.3 s.

## Decision

- Pre-commit formats the staged files with Oxfmt, then runs `scripts/lint-staged.ts`. It runs the `oxlint` call of the workspace that owns each staged file, on those files only.
- Typecheck leaves pre-commit.
- Pre-push keeps the affected gate of `pnpm check:affected`. Tests run in CI only, as in 0049.
- The Turbo calls in hooks and root scripts unset `TURBO_CACHE_DIR`, so a sandboxed agent shell uses the repository cache.

## Consequences

- A commit takes about 1.5 s. A type error reaches the author on push, or earlier through `pnpm check:affected`.
- `scripts/lint-staged.ts` does not run `next typegen` for `apps/examples/next`; the pre-push gate does.

## Alternatives considered

- Keep the whole gate on commit: costs 16 to 24 s cold and invites skipped hooks.
- Drop the hooks: leaves formatting and lint to CI.

## Amendment, 2026-12-15: the cheap CI gates run on push

Of 39 task failures in 35 failed `Verify / static` jobs in December, `size` caused 9, `knip` 4, `gen:check` 3 and `docs:drift` none, and each cost a CI round trip for a check that takes seconds. The pre-push gate of `pnpm check:affected` now runs `lint:root lint typecheck gen:check size knip docs:drift`, affected only and cached, so it matches the selection `Verify` uses on a pull request.

- Measured warm on this repository, a docs-only change takes 0.4 s of Turbo time with every task cached, and a one-line change in `src/cli/rls` takes 1.4 s once cached. Cold, the same docs-only change took 4.9 s (`knip` and `docs:drift`), and the `src/cli/rls` change took 90 s, of which the `permdock` build and the dependent typechecks were already in the gate; `size` adds 15 s for its vitest run.
- `turbo boundaries` is the first step of the pre-push hook and of `pnpm check:affected`: a package test that imported a root script reached CI as the one red check because the gate did not run it. It covers the whole repository and takes 4.0 s here (3.8 s on the CI runner). The repository's own script tests run as the root task `test:scripts` in `pnpm verify` and `Verify`, not in the hook.
- `size` needs the build, but `lint` and `typecheck` already depend on `^build`, so the gate adds no build that it did not already pay.
- `next-better-supabase` splits `gen:check` in two. `gen:check:database` runs `better-supabase gen --check`, which starts Postgres 17 in a container. CI, `pnpm verify` and the database workflows run it; the hook does not, and without a Docker daemon it exits with one message that names Docker.
- `audit:high` stays out of the hook. It asks the live advisory database, so a push can fail on an advisory published after the commit; pnpm 12 has no offline mode, and with the registry unreachable it retries for 70 s before it exits 1, the same code as a finding. Dependabot branches, where it failed in December, never run the hook.
