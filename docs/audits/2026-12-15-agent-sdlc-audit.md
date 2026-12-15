# Agent SDLC audit, 15 December 2026

This report audits how well this repository lets coding agents ship changes without a person checking each attempt. It follows the five questions of the "Reinventing the SDLC around superintelligence" guide and proposes work; it changes nothing else.

**Scope:** `origin/main` at `fa99015bd`, 2,877 non-merge commits from 6 September to 15 December 2026 (546 `fix`, 873 `feat`). **Method:** `rg` counts over the tree, `git log` over the full history, the GitHub REST API for the 400 most recent `CI` runs (1 to 15 December), the 500 most recent runs of every workflow, the jobs and logs of all 66 failed `CI` runs, all 15 review comments and the 100 most recent issue comments, and a cold start in a fresh cloud container (4 CPUs, 15 GB shared with another agent, Docker client but no daemon, `PORTLESS=0`). Counts exclude `node_modules`, `dist` and `.next`.

## Summary

The repository already sits high on the pyramid. Lint suppressions are rare (224 in the whole tree, 100 in the library source), every `"off"` rule in `oxlint.config.ts` carries a reason and a finding count, 13 invariant test files mirror the invariant list, and `main` was green on 77 of 84 pushes in December. 52 of 74 pull request branches were green on their first completed `CI` run.

The cost sits in four places.

1. **Documented commands that do not do what they say.** `pnpm doctor` runs pnpm 12's built-in `doctor` and exits 0 without running any PermDock doctor. Two rule files cite deleted files, and documented timings are 3 to 6 times what this container measured.
2. **Agents without Docker are blind to the database.** A one-line change in `src/cli/rls` selects 154 integration files, and 116 of them need Docker or a native Postgres that refuses to start as root. `gen:check` and `doctor` fail for the same reason. `fix(rls)` is the largest fix scope (100 of the last 400 fixes).
3. **Wall-clock assertions on shared runners.** 5 elapsed-time assertions in 3 functional integration files caused 3 of the 25 failed integration jobs and 1 of the 6 red `main` runs; a relative timing in the `rls-bench` project caused another.
4. **Cheap gates only in CI.** `size`, `knip`, `gen:check` and `audit:high` account for 20 of the 39 task failures in the 35 failed `Verify / static` jobs, and two merges 28 seconds apart turned `main` red on size.

## 1. The codebase agents inherit

### Suppressions

| Pattern                            | Total | Outside tests | Note                                                     |
| ---------------------------------- | ----- | ------------- | -------------------------------------------------------- |
| `oxlint-disable`, `eslint-disable` | 224   | 198           | 100 in the library source, 62 in examples, 45 file-level |
| `no-await-in-loop`                 | 54    | 54            | sequential I/O and measurement scripts                   |
| `react-hooks/exhaustive-deps`      | 19    | 19            | 15 in vendored ReUI files of one example                 |
| `vitest/prefer-import-in-mock`     | 10    | 0             | 29 `vi.mock` calls in 25 files                           |
| `@ts-expect-error`                 | 106   | 0             | type tests                                               |
| `as unknown as`                    | 257   | 77            | 59 in the library source, rule off with a count          |
| `.skip`, `.only`, `.todo`          | 0     | 0             | lint errors (`oxlint.config.ts:613`)                     |

No cluster here is worth a config change; no rule is suppressed hundreds of times with a stock reason, as in the sibling repositories. One stale claim: `docs/decisions/0062-next-baseline-file-lint-suppressions.md:19` says no other file has a file-level oxlint suppression, and six files under `scripts/` now carry one.

### Mistakes traced to their source

The sample is the 400 most recent `fix` commits (13 October to 15 December). By scope: `rls` 100, `cli` 50, `doctor` 31, `supabase` 26, `better-supabase` 22, `example` and `examples` 41. Of the file touches by those commits inside `packages/permdock/src`, 708 are under `src/cli`, 82 under `src/core`.

| Category                                               | Fixes | The pattern that teaches it                                                             |
| ------------------------------------------------------ | ----- | --------------------------------------------------------------------------------------- |
| Generated SQL grants, definer functions, `search_path` | 25    | 193 `create or replace function` templates in 54 files; the rule test covers one config |
| Example migrations lag the generated helpers           | 14    | Checked only in the `Database` workflow; `gen:check` for the example needs Docker       |
| Doctor codes collide                                   | 5     | Codes numbered by hand; four renumbers (PD161 to PD164) on 9 December                   |
| An export that should be private                       | 6     | `knip` runs only in CI                                                                  |
| A clock read bypasses `core/time.ts`                   | 3     | `no-restricted-properties` is on with nothing configured                                |
| `realtime.send` and `plpgsql_check`                    | 5     | Five fixes to one call; the lint runs only in the `Database` workflow                   |

Evidence: `tests/cli/generated-sql-rules.test.ts:111` runs its rules on `fixtures/named-scopes.ts` only. Each doctor check is a function named after its code (`pd163`), so parallel branches take the same next number. `5b00fee5e` routed clock reads through `core/time.ts` on 16 October; `4cf5d674d`, `43e1255c6` and `8759d298b` fixed new direct reads in December, and `oxlint.config.ts:146` enables `no-restricted-properties` with no property.

Three findings behind the table:

- **The pre-push gate leaves out the gates that fail.** `lefthook.yml` runs only `lint:root`, `lint` and `typecheck` on push. The 35 failed `Verify / static` jobs in December hold 39 task failures: lint 12 (all on Dependabot toolchain bumps), `size` 9, format 5, `knip` 4, `audit:high` 4, `gen:check` 3, `typecheck` 1 and `doctor` 1.
- **`tests/bundle/src/baseline.json` is the most changed file since 1 November** (123 commits). The size is deterministic; the cost is the CI round trip.
- **Concurrent merges break `main`.** On 6 December `#440` and `#441` merged 28 seconds apart, each within 1% of the size baseline; together `./cli` reached 1,068,644 bytes against 1,057,341 and `main` stayed red for two pushes. On 7 December `#455` merged a minute after `#454` and failed `tests/rls/presets.test.ts` on `main`. Branch protection is strict on `CI` and prevented neither.

Review by people is thin: all 15 review comments (3 October to 8 December) are code scanning findings, 10 of them the zizmor finding that `docs/agents/audit-rejected-findings.md` already rejects.

### Cleanups a senior engineer would make first

1. **Take the timing assertions out of functional tests.** `tests/integration/src/rls-permission-keys.test.ts:212`, `hook-token-shape.test.ts:308` and `:311` and `custom-role-holders.test.ts:130` and `:206` assert wall time on a shared runner. Move them to the `rls-bench` project and enforce timings there only on the platform a record came from, as `scripts/runtime-perf.ts` does; `bench/approver-request-ids.test.ts:362` turned `main` red on 2 December.
2. **Add `size`, `knip`, `docs:drift` and the Docker-free `gen:check` tasks to `check:affected`.** About 25 s together on this machine, against 16 of the 39 task failures.
3. **Turn on a merge queue for `main`.** It is GitHub configuration and catches the adjacent-merge reds and the doctor code collisions.
4. **Configure `no-restricted-properties` for `Date.now`** outside `src/core/time.ts`, so the October refactor holds without review.
5. **Run `generated-sql-rules.test.ts` over every fixture config**, not only `named-scopes.ts`. The rules are already written.

## 2. Hands and eyes

### What an agent can observe today

| Evidence        | Size                                              | Needs Docker |
| --------------- | ------------------------------------------------- | ------------ |
| Unit tests      | 1,000 files, 12,799 tests, 67 snapshot files      | No           |
| Invariant tests | 13 files; 8 and 12 in `tests/bundle`              | No           |
| Type tests      | 71 `.test-d.ts` files, TypeScript 5.9, 6 and 7    | No           |
| Integration     | 199 files: 40 on PGlite, 135 call `startPostgres` | Most         |
| Runtimes        | 10 tests under Bun, Deno and workerd              | No           |
| Size and perf   | `tests/bundle` baselines, 6 budgets in `scripts`  | `rls-bench`  |
| Browser         | 10 `instant()` specs in two examples              | Partly       |
| Examples        | 42 apps, each with a `doctor` task                | One          |

### Cold start, measured

Following `AGENTS.md` and `CONTRIBUTING.md` only, from a checkout with no `node_modules`; documented times are from `AGENTS.md:58` and `:64`. Heavy commands ran one at a time; the load average reached 6.3 on 4 CPUs during the unit suite, so large timings are upper bounds.

| Command                                 | Time             | Result                                                   |
| --------------------------------------- | ---------------- | -------------------------------------------------------- |
| `pnpm install`                          | 20.0 s           | Pass; optional native builds print `gyp ERR!`            |
| `pnpm check`, cold                      | 98.2 s           | Pass, 115 tasks with the build; documented 16 to 24 s    |
| `pnpm check`, warm                      | 9.0 s            | Pass; `format:check` alone 4.9 s; documented 1 s         |
| One test file                           | 2.9 s            | Pass, `tests/invariants/01-fail-closed.test.ts`          |
| `vitest run tests/core`                 | 25.9 s           | Pass, 197 files; documented 6 s                          |
| Unit suite                              | 204.7 s          | Pass, 12,669 tests, 130 skipped; documented 35 s         |
| `pnpm build`                            | 114.6 s          | Pass, 3 Turbopack warnings in one example                |
| `pnpm test:integration`                 | 132.4 s          | Fail: 145 of 186 files, no container runtime             |
| The same, `PERMDOCK_POSTGRES_BIN`       | 128.0 s          | Fail: `initdb` cannot run as root                        |
| `pnpm test:runtimes`                    | 3.1 s            | Pass, Bun, Deno and workerd                              |
| `pnpm size`, `docs:drift`, `knip`       | 7.1, 0.5, 15.1 s | Pass                                                     |
| `pnpm gen:check`                        | 8.9 s            | Fail: one example starts a testcontainer                 |
| `pnpm doctor`                           | 0.4 s            | Exit 0 from pnpm's built-in; no PermDock doctor ran      |
| `pnpm run doctor`                       | 27.2 s           | Fail: the same example and container                     |
| `typecheck:compat`, `typecheck:entries` | 22.7, 8.3 s      | Pass                                                     |
| `pnpm cli:startup`                      | 8.2 s            | Pass, `generate --check` 385 ms against a 600 ms ceiling |
| `pnpm typecheck:perf`                   | 22.3 s           | Fail: check time 3.15 s over 3 s and 11.1 s over 8 s     |
| `pnpm generate:perf`                    | 0.4 s            | Fail: no `/usr/bin/time`                                 |
| `pnpm runtime:perf`                     | 27.0 s           | Pass; timings are notes against a darwin-arm64 record    |

Not run: `pnpm rls-bench` (Docker), `pnpm test:e2e` (no Playwright browsers, and the specs start `next build` and `next start`, which this audit did not run on a shared machine), and `pnpm verify` as one command, because its parts above already fail here.

Five defects behind the table, each fixable in the tool rather than in prose:

- **`pnpm doctor` is shadowed.** pnpm 12 has a built-in `doctor`, so `AGENTS.md:73` and `README.md:129` document a command that never reaches the script. No other root script collides, apart from `test`, which pnpm forwards.
- **`generate:perf` hides its prerequisite.** `scripts/generate-perf.ts:136` spawns `/usr/bin/time -v`, and `measure()` at line 159 reports the missing binary as `permdock generate ... exited 1` and `undefined`.
- **`typecheck:perf` enforces wall time only off CI** (`scripts/typecheck-perf.ts:27`), so it fails on a 4-core Linux machine. The runner measured 9.26 s against the same 8 s ceiling on 9 December and passed.
- **The integration suite fails file by file**, 145 times, instead of once at start with a message naming Docker and `PERMDOCK_POSTGRES_BIN`.
- **Docker scope is stated wrongly.** `README.md:86` names two commands; `gen:check` and `doctor` also need Docker, and `CONTRIBUTING.md:28` makes `pnpm run verify` the setup step.

### Where agents are blind

- **The database, without Docker.** The native path (`tests/integration/src/support/postgres-17.ts:36`) runs `initdb` directly, which refuses root, and cloud sessions run as root.
- **Tests that exist only in CI.** `packages/permdock/vitest.config.ts:57` requires the official AuthZEN vectors only when `CI` is set, so `tests/testing/authzen.test.ts:90` vanishes locally unless `pnpm authzen:vectors` ran; no agent-facing file names that script. `tests/runtimes/src/runtimes.test.ts:186` skips a missing runtime locally and fails it in CI.
- **The deployed apps.** `local-dev-portless-agent-browser.mdc` says to check UI on the Portless URL, which does not exist under `PORTLESS=0`.
- **After release.** Nothing checks that a doctor or RLS fix holds in an adopter, although CentraKit and better-supabase run the doctor in CI.

### One verification path: RLS generation

RLS generation is the highest-churn subsystem: 100 `fix(rls)` commits in the sample, 111 files and 36,234 lines in `src/cli/rls`. On 9 December `claude/pd-8-9-sod-tenant-auth` failed three tests in `rls-approval-excludes.test.ts` with Postgres error `42P18`, which only a real Postgres reports and an agent without Docker cannot see.

The parts of a proof exist: `scripts/select-tests.ts` picks the files (a one-line change to `src/cli/rls/approval-excludes.ts` selected 197 unit and 154 integration files in 3.1 s and 4.3 s), `generated-sql-rules.test.ts` and `rls-golden-signatures.txt` hold the output, 40 integration files run on PGlite, and `permdock rls verify --kind pgtap` writes pgTAP from fixtures. What is missing is a database the session can start. The work extends the existing harness:

1. `tests/integration/vitest.config.ts` gets a global setup that probes for a container runtime or `PERMDOCK_POSTGRES_BIN` once and exits with one message naming both.
2. `startNative` in `postgres-17.ts` runs `initdb` and `postgres` as an unprivileged user when the process is root, and checks the server major against the 17 the docs require.
3. The selected files that need only SQL semantics (types, grants, policies) move to the PGlite helper the 40 files already use. 38 of the 154 selected files run without Docker today, 34 of them on PGlite.

The test for this work: in a fresh container with no Docker daemon, `pnpm test:changed:integration` after a change in `src/cli/rls` runs every selected file.

### Evidence by kind of change

| Change               | Convincing evidence                                                                |
| -------------------- | ---------------------------------------------------------------------------------- |
| Evaluation semantics | Invariant tests, the policy matrix, a property run with its seed                   |
| RLS or hook SQL      | The SQL diff, the statement rules on every fixture, the selected integration files |
| Doctor rule          | Findings on a firing and a non-firing fixture and on the 42 example doctors        |
| CLI command or flag  | The help snapshot diff and a `--json` run in an example                            |
| Adapter              | The matching conformance runner and the `tests/bundle` sizes                       |
| Performance          | The budget output on the platform its record came from                             |

## 3. Property tests and formal models

One property test exists: `packages/permdock/tests/core/snapshot-wire.test.ts:130` checks with `fast-check` (pinned at 4.11.0 in the catalog) that a snapshot decodes to the form the server evaluated, over 200 generated subjects. Everything else is example-based.

How the 15 invariants are held today:

| Invariant                    | Held by                                             | Kind                                        |
| ---------------------------- | --------------------------------------------------- | ------------------------------------------- |
| 1 Fail-closed                | `01-fail-closed.test.ts`, 13 cases                  | Examples                                    |
| 2 Deny overrides allow       | `02-deny-overrides.test.ts`, 9 cases                | Examples                                    |
| 3 No string keys             | `03-references.test-d.ts`                           | Types                                       |
| 4 Frozen JSON leaves         | `04-frozen-leaves.test.ts`, 5 cases                 | Examples                                    |
| 5 Identity by key            | `05-identity-by-key.test.ts`, 4 cases               | Examples                                    |
| 6 Portable-first             | `06` loops over every operator                      | Registry; one parity row                    |
| 7 Immutable instances        | `07` scans for top-level `let`, `AsyncLocalStorage` | Scan                                        |
| 8 Client entries             | `tests/bundle`                                      | Scan                                        |
| 9 Boundary validation        | `09`, 6 cases                                       | Examples; 28 `trusted: true` sites unlisted |
| 10 Prototype-safe, no eval   | `10` source scan, `no-eval`, `no-new-func`          | Scan; paths by example                      |
| 11 `service_role`, approvals | `11`, 7 cases; `generated-sql-rules`                | Examples                                    |
| 12 Runtime dependencies      | `tests/bundle`, `runtime-imports.test.ts`           | Scan                                        |
| 13 Authentication upstream   | `13`, 7 cases                                       | Examples; claim sources are prose           |
| 14 Naming                    | `14` export scans, `docs:drift`                     | Scan for exports only                       |
| 15 Cloud optional            | `15`, 7 cases                                       | Examples                                    |

The best targets, in order:

1. **Condition parity on PGlite (property tests).** Generate condition trees over the portable operators and rows; the in-process evaluator, the Drizzle, Prisma and Kysely `where` forms and the SQL run on PGlite must agree. This turns invariant 6's one parity row into a search, without Docker.
2. **Fail-closed and deny overrides (property tests).** For arbitrary policies, subjects and malformed inputs, `can()` never throws, the outcome is one of three values, a matching deny always yields `denied`, and grant order never changes an outcome.
3. **Stores never decide (metamorphic tests for invariant 15).** Decisions with a `DecisionSink`, `ApprovalStore` or `SnapshotSource` that throws, hangs or returns garbage must equal the in-process default. The conformance runners in `src/testing/conformance` already drive each interface.
4. **Approval tokens and lifecycle (property tests, then a small TLA+ model).** Changing the key, resource, subject or actor changes the token; an approver is never the actor; a resume re-runs `decide`. Invariant 11 is long enough that a model states it more precisely than prose.
5. **Generated SQL rules over generated configs.** Feed generated `rls` option sets to the rule function in `generated-sql-rules.test.ts`.

Skip adapters, docs and examples: `testHttpAdapter`, `docs:drift` and the type matrix cover them at lower cost.

## 4. Rules and skills

### Size

| Corpus                     | Size                            |
| -------------------------- | ------------------------------- |
| `AGENTS.md`                | 13,489 bytes                    |
| `.agents/rules`, 18 files  | 126,737 bytes; 10,525 always on |
| `docs/agents`, 11 files    | 39,104 bytes                    |
| `packages/permdock/skills` | 8 skills, 258,454 bytes         |
| `.agents/skills`, vendored | 158 skills, 19.7 MB             |

Editing `src/cli/rls/approval-excludes.ts` attaches 10 rules, 99,650 bytes with `AGENTS.md`. Editing `src/core/decide.ts` attaches 74,837 bytes. Four `naming*` files make up 59,350 of the 99,650.

### Duplicates of a mechanical check

These lines repeat what a tool already rejects:

- In `architecture.mdc`: the exhaustive `switch` (`oxlint.config.ts:371`), the `SAFETY:` comment (line 402), the 1,000-line limit (line 142), the banned date libraries (lines 80 to 84) and the adapter kits (`packages/permdock/oxlint.config.ts:51` to `67`).
- No `.only` or `.skip` (`testing.mdc`; `oxlint.config.ts:613`), the commit and PR title format (commitlint, `verify.yml`), and no `eval`, top-level `let` or `AsyncLocalStorage` (the invariant 7 and 10 scans).

### Contradictions and stale lines

- `.agents/rules/architecture.mdc:23` names `packages/permdock/tests/package/adapter-kits.test.ts`, deleted by `9124ac171` on 20 November.
- `.agents/rules/cli.mdc:37` names `core/renames.ts` and says `docs:drift` checks it; the file was removed by `97b6d5a09` on 29 October.
- `.agents/rules/source-map.mdc:11` says `src` has 63 folders; it has 65.
- `testing.mdc:24` counts 10 container files and 108 `startPostgres` files; the tree has 6 and 135.
- `CONTRIBUTING.md:31` says pre-commit runs `check:affected`; `lefthook.yml` runs it on pre-push.
- The documented timings, the Docker scope and `pnpm doctor`, all in section 2.

### Rules to promote

| Prose rule                            | Mechanical form                                                      | Misses today                        |
| ------------------------------------- | -------------------------------------------------------------------- | ----------------------------------- |
| Rule files name real files            | `docs:drift` over backticked paths in `.agents/rules`, `docs/agents` | 2                                   |
| `pnpm <name>` reaches the script      | `docs:drift`: fail a pnpm built-in that is also a root script        | 1                                   |
| `writing.mdc`                         | A prose check, as in better-supabase's `scripts/check-prose.ts`      | 82 em dash lines in docs and skills |
| Files are kebab-case                  | `unicorn/filename-case`, off at `oxlint.config.ts:265`               | 9                                   |
| Clock reads go through `core/time.ts` | `no-restricted-properties` on `Date.now`                             | 3 fixes                             |
| Request data is never trusted         | An allowlist test of `trusted: true` sites                           | 28 unlisted                         |

### Ablation tests

Run three tasks five times with the rule and five times without, in fresh sessions, and compare the first `CI` result, the rule's own violations and the diff size.

1. **The four `naming*` files** (59 KB on every `src/cli/rls` edit). `naming.mdc` is mostly an inventory that `naming.mdx` and `docs:drift` hold. Tasks: fix a bug in `src/cli/rls/rows.ts`, add a doctor rule, add an HTTP adapter option.
2. **`change-checklist.mdc`** (14,765 bytes, 39 rows, 12 of them backed by a test or `docs:drift`). Tasks: add a condition operator, a CLI flag and a `TenantSettings` field. Keep only the rows that change the result.
3. **`invariants.mdc`** against `tests/invariants`. Tasks: add a membership source, change a hook default, add an agent adapter option.

## 5. One loop to trust

### A narrow autonomous lane: Dependabot repair

Dependabot accounts for 22 of the 66 failed `CI` runs in December, and 9 of its 13 branches in that window never turned green. The failures are mechanical and their fixes are already commands in the repository.

| Failure on Dependabot branches              | Jobs | Existing fix                                                  |
| ------------------------------------------- | ---- | ------------------------------------------------------------- |
| Lint after an `oxlint` bump                 | 12   | `pnpm fix` (43 `Missing return type`, 18 blank-line findings) |
| `oxc-parser` ahead of better-supabase's pin | 8    | Hold the version `tests/package/parser-pins.test.ts` names    |
| Format after an `oxfmt` bump                | 4    | `pnpm format`                                                 |
| Size over 1%                                | 5    | `node src/write-baseline.ts` in `tests/bundle`                |
| Integration config fails to load            | 11   | Hold the dependency that breaks it                            |

1. **Split the group.** `.github/dependabot.yml` puts every npm update in one `dependencies` group. A separate group for the lint and format toolchain, and an `ignore` for `oxc-parser` while it must match better-supabase, keep one red package from holding the rest.
2. **Repair.** An agent checks out a red Dependabot branch, runs only `pnpm fix`, `pnpm format` and `write-baseline.ts`, and pushes once. A CI step rejects the push if the diff touches files other than those the commands write.
3. **Merge by rule.** A green repaired branch whose diff is lockfile, catalog, formatting and baselines merges through the merge queue. Anything else gets a label and waits for a person.

Run steps 1 and 2 for two weeks with a person merging, then widen. The doctor is the next lane: 31 `fix(doctor)` commits, fixture tests, and adopters whose CI reports a wrong finding.

### The loop above the loop

A weekly script reads the last week of `fix` commits and failed `CI` jobs and prints the tables of section 1 with counts. Every category that appears twice gets one of four outcomes, in this order: delete the example agents copy, change the API so the mistake cannot be written, add a check to `check:affected` or `docs:drift`, or extend the integration harness. A new line in a rule file is the last resort and has to say why none of the four fits.

## Shortlist

Ordered by effect against effort.

1. **Fix the commands that report the wrong thing.** Small. Document `pnpm run doctor`, extend `docs:drift` to reject a pnpm built-in that shadows a root script and a backticked path that does not exist, and make `generate:perf` name a missing `/usr/bin/time`. Done when `docs:drift` fails on a planted `pnpm doctor` and on the two stale rule paths.
2. **Move the 5 wall-clock assertions out of functional integration tests, and gate the bench timings by platform.** Small. Done when no file in `tests/integration/src` asserts elapsed time, and `main` has no timing red over the next two weeks.
3. **Add `size`, `knip`, `docs:drift` and the Docker-free `gen:check` tasks to `check:affected`, and turn on a merge queue.** Small. Done when the pre-push gate runs them in under 30 s warm and two weeks pass with no size or adjacent-merge red on `main`.
4. **Make the integration harness work without Docker.** Medium. One start-up probe, a native Postgres that runs as root, and the SQL-only files on PGlite. Done when a fresh container with no Docker daemon runs `pnpm test:changed:integration` for a change in `src/cli/rls` to completion.
5. **Property tests for invariants 1, 2, 6 and 15**, with condition parity on PGlite first. Medium. `fast-check` is already a pinned dependency. Done when the four properties run in the unit suite with a printed seed and a failing seed reproduces with one command.

Which slice should start first?
