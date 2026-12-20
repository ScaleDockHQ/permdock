# Protected item benchmark

Run the item benchmark from the repository root after building `permdock`. Use a local Docker daemon or set `PERMDOCK_POSTGRES_BIN` to a local Postgres 17 `bin` directory. The integration harness starts a fresh, disk-backed Postgres 17 for each dataset and stops it before starting the next. It accepts no application database URL.

```sh
PERMDOCK_SCALE=items PERMDOCK_SCALE_TIER=smoke pnpm --filter @permdock/integration exec vitest run --project rls-bench bench/item-scale.test.ts --bail=1
```

Omit `PERMDOCK_SCALE_TIER` for all six datasets, or set it to `100k`, `1M` or `10M` for one pair. Allow several GiB of free database storage for the largest pair. The existing `pnpm bench:scale` command measures a separate multi-table baseline.

```sh
PERMDOCK_SCALE=items pnpm --filter @permdock/integration exec vitest run --project rls-bench bench/item-scale.test.ts --bail=1
```

The runner writes `tests/integration/tmp/item-scale/<tier>-<layout>.json` after each trial. It replaces previous results for the same dataset. Use `complete` to distinguish a finished dataset from a partial run. A failure stops new work in that trial. Queries have a 15-second statement timeout, seed statements have five minutes and trials stop admitting requests after 60 seconds. Each dataset has a 45-minute test timeout.

## Workload

Each full tier seeds the requested number of protected `public.item` rows in one organisation (`hot`) or evenly across 1,000 (`spread`). Both layouts have 12,000 memberships, 100,000 custom grants and 100,000 Storage objects. The other project tables stay empty. Smoke uses 2,000 items, 2,000 objects and 4,000 grants. It checks the workload, not performance.

The benchmark uses the scale project's generated database policies and subject functions. Each request checks out a connection from a pool of 32, starts a transaction, sets `authenticated` and synthetic claims, checks the result and commits. The caller holds a custom editor role in the target tenant and a read-only membership in eleven others. Preflight checks the generated policies for an editor, a read-only member and a non-member. Preflight writes roll back.

After warming each concurrency level (1, 4, 16 and 32), the runner measures three trials of each workload:

- Reads cycle through first and last keyset pages of 50 items, an item by ID, a Storage object and a prefix list, readable and editable tenants, and both full and tenant-scoped subjects.
- Mixed trials add one committed revision increment per nine reads.

Each trial runs 128 requests per query shape, or six for smoke. Latency includes pool checkout, transaction setup, SQL, validation, commit and JSON serialisation. The report gives nearest-rank p50, p95 and p99 for completed requests and pool checkout. Bytes measure UTF-8 JSON rows, not wire traffic. CPU time and sampled peak RSS describe the Node runner, not the database. The database section records settings and relation sizes after seeding. `plans` holds authenticated `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` results outside the timed trials.
