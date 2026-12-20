# Commands

Run commands from the repository root with pnpm 12.18.0 on Node.js 26.

## Fast local feedback

```bash
pnpm agent:check --plan [paths...]   # read-only impact plan: workspaces, guides, examples, checks, prerequisites
pnpm agent:check [paths...]          # run the fast local subset for the diff or given paths
pnpm check                           # format:check, lint:root, lint, typecheck, typecheck:tooling
pnpm check:affected                  # pre-push gate against origin/main (boundaries, static gates, audit:high)
pnpm build                           # turbo run build (tsdown)
pnpm test:changed                    # unit test files the diff reaches (fetches authzen vectors when needed)
pnpm test:changed:integration        # integration test files the diff reaches (needs Docker or PERMDOCK_POSTGRES_BIN)
pnpm --filter permdock exec vitest run <path>   # one test file; add --reporter=dot
```

## Full verification and quality gates

```bash
pnpm verify                          # every CI gate except integration and runtimes; Docker for gen:check:database, doctor, rls-bench
pnpm test                            # vitest unit + type tests; coverage only with COVERAGE=1
pnpm test:scripts                    # root scripts/*.test.ts vitest project
pnpm test:integration                # Postgres: Docker or native 16 and 17
pnpm test:runtimes                   # Bun, Deno, workerd; CI requires all three
pnpm lint && pnpm format             # oxlint, oxfmt; `pnpm fix` applies both
pnpm knip                            # unused files, exports, dependencies
pnpm size                            # per-entry gzip, failing 1% above the record
pnpm typecheck:entries               # every entry's .d.ts with skipLibCheck: false (after pnpm build)
pnpm docs:drift                      # docs match doctor codes, entries, names, guides and budgets
pnpm suppressions:check              # lint suppression and @ts-expect-error budget ratchet
pnpm corrections:check               # verify fix commits carry a regression test
pnpm corrections:report              # weekly repeat-cause report over recent fix commits and suppressions
pnpm openapi:check                   # OpenAPI schemas match committed snapshots
pnpm gen:check && pnpm run doctor    # catalogs and SQL current; doctors (always include `run`)
pnpm authzen:vectors                 # fetch official AuthZEN interop vectors into the gitignored fixture folder
pnpm audit:high                      # pnpm audit at high severity
```

## Performance baselines

```bash
pnpm typecheck:perf                  # tsc --checkers 1 instantiation and time check
pnpm generate:perf                   # generator time and peak RSS against scripts/generate-perf.json
pnpm runtime:perf && pnpm rls-bench  # runtime matrix, plan-shape gate (rls-bench needs Docker)
pnpm cli:startup                     # CLI startup ceiling
```

## Local dev and releases

```bash
pnpm dev:portless                    # https://permdock.localhost, docs at /docs
pnpm dev:docs                        # apps/docs on :3001, no Portless
pnpm dev:marketing                   # apps/marketing on :3000, proxies /docs
pnpm env:pull                        # .env.local from Vercel development
pnpm changeset                       # every user-visible change
```
