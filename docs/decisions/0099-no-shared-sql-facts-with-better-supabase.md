# 0099. PermDock keeps its own SQL facts and does not read better-supabase's

- Status: accepted
- Date: 2026-12-08

## Context

The improvement plan of 2026-12-07 (item P12) asked whether PermDock and better-supabase should share one SQL facts layer, because a project that uses both runs two readers over the same schema and migrations, and three builds of libpg_query are installed: `libpg-query` 18.3.0 under `pgsql-parser` 18.4.9 (PermDock, exact pins of decision 0077), `@supabase/pg-parser` 0.1.7 (better-supabase) and `@libpg-query/parser` 17.6.10 (pg-topo). The open question was that a shared package couples the release trains of the two libraries.

Both libraries now keep facts on disk, so the shared parse the plan counted no longer happens on every run:

- PermDock (`src/cli/sql/memo.ts`, since #456) parses each text once per run and keeps per-file facts under `node_modules/.cache/permdock/v1/sql-facts/<cli version>/<kind>-<version>/<sha256>.json`. The kinds are schema tables, schema writes, created keys, the RLS index scan and pg-topo's analysis for PD125.
- better-supabase (ADR 1308) keeps `FileFacts` in one `facts/files.json`, salted with its CLI version, a hash of every CLI file and the pg-parser version, and keyed on the Postgres grammar and the text's SHA-256.

The two fact sets do not match. better-supabase's `FileFacts` (tables, columns, keys, indexes, policies, grants, functions) covers PermDock's schema tables and index scan, but not schema writes or created keys, and PermDock's policy rules (PD146 to PD154), PD131, PD128 and PD137 read libpg_query trees of policy and function bodies, which no fact file holds. The trees also differ: PermDock parses with the Postgres 18 grammar, better-supabase with the grammar its config names.

Measured on the scale fixture of `scripts/scale-fixture.ts` (537 tables, 904 migrations, 53 MB of SQL), Node 26, `/usr/bin/time -l`, a shared machine at load 18 to 20:

| `permdock generate --only rls --dry-run` | Wall  | User CPU | Peak RSS |
| ---------------------------------------- | ----- | -------- | -------- |
| `--no-cache`                             | 1.9 s | 2.0 s    | 557 MB   |
| Warm                                     | 1.6 s | 0.5 s    | 187 MB   |
| One schema file changed                  | 1.9 s | 0.7 s    | 275 MB   |

`permdock doctor` on the same project: 3.6 to 3.9 s wall and 4.2 s user cold, 2.7 s wall and 3.1 s user warm. PermDock's fact store for it is 14 MB. Reading a 36 MB JSON fact file, about the size of better-supabase's store for a project of this size, took 57 to 73 ms.

## Decision

PermDock does not read better-supabase's facts, and the two libraries do not share a facts package or a cache format.

- In the common case, a run after a few files changed, PermDock parses only those files: 0.2 s of user CPU over a warm run above. That is the most a shared layer could save per run.
- A shared layer helps only when PermDock's store is cold and better-supabase's is warm and of a matching salt. On a fresh checkout or CI both are cold, and better-supabase's salt changes with every better-supabase release, so the case is rare.
- Reading better-supabase's store would make PermDock depend on an internal file of another library whose salt, shape and grammar it does not control. A shared package would tie each fact change to a release of both libraries, and PermDock would still parse every policy and function body itself.

## Consequences

No code changes. Each library keeps its own reader, cache and parser pin. A project that runs both pays one parse per changed file per tool.

Revisit when one of these holds: both libraries parse with the same libpg_query build and grammar; better-supabase exports a versioned facts reader (for example a `better-supabase/sql-facts` entry with a documented, semver-covered shape) that holds policy and function bodies as trees; or a measured warm or one-file run of PermDock spends more than 1 s parsing SQL on the scale fixture.

## Alternatives considered

- **Read better-supabase's facts through a public export when it is installed**, as an optional peer with PermDock's own parser as the fallback. It needs a new public export in better-supabase, and it covers two of PermDock's five fact kinds, so PermDock would still parse most files. The saving is under 0.2 s per run once both stores are warm.
- **A third package both libraries depend on.** It removes one libpg_query build at best, and each fact change would need a release of three packages in order. Neither library's own numbers ask for it.
- **One cache format only.** Two readers with different trees and salts would still write different entries, so a shared format saves no parse.
