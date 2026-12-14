# pnpm catalog

Every external dependency is an exact pin in the `catalog` of `pnpm-workspace.yaml`; `package.json` files say `catalog:`.

- Add with `pnpm add <name>` in the workspace, or `pnpm add -w -D <name>` at the root. pnpm writes the catalog entry and picks the newest version older than `minimumReleaseAge` (1440 minutes). Never lower or bypass that gate.
- Look versions up at run time with `pnpm view <name> version`; do not trust a version from memory.
- A workspace package added with `pnpm add` lands in the catalog as `workspace:*` and in `package.json` as `catalog:`. Remove the catalog line and write `"workspace:*"` in `package.json` by hand.
- `pnpm add` prunes catalog entries that no workspace uses any more. Check `git diff pnpm-workspace.yaml` after every add and restore anything removed by mistake.
- Insert new catalog lines in place. Re-sorting the whole catalog rewrites unrelated lines.
- Never undo someone else's uncommitted `package.json` edits with `git checkout --`: they may hold dependencies not yet committed.
- To develop against an unpublished sibling release, point its catalog line at `link:../<repo>/packages/<name>` and never commit that line. While it is in place, export `pnpm_config_strict_peer_dependencies=false pnpm_config_verify_deps_before_run=false` for every command, hooks included. Otherwise the peer range fails the install, and the dependency check reinstalls the published version whenever the lefthook stash hides the link, so lint runs against the old types.

## Pre-release pins

- `better-supabase` 0.108.0 is the catalog pin; 0.107.0 is the peer floor and `better-supabase-floor` (decision 0107, under the rule of 0094). 0.109.0 and later are held: their `act-cases.json` version 2 reads an agent level without `tools` as no tools and without `read_only: false` as read-only, while `actorOf` and `rls.readOnlyActors` still default an agent to every tool and writable, so `tests/supabase/act-parity.test.ts` fails until PermDock takes the stricter reading.
- `@orpc/server`, `@orpc/client`, `@orpc/contract`, `@orpc/openapi` 2.0.0-beta.54: `permdock/orpc` targets oRPC 2's `openapi()` metadata. better-supabase 0.87.0 peers on `>=2.0.0-beta.53` (decision 0080).
- `drizzle-orm` 1.0.0-rc.5: the release candidate the standard asks for; the peer also accepts 0.40.
- `@supabase/pg-delta` 1.0.0-alpha.62 (`pg-topo` comes in as its peer): Declarative Schemas 2.0 for `tests/integration` and `db diff`.
- Prisma 8 stays on 7.10 until its blocker clears (0018).

## Taken ahead of `trustPolicy`

`workflow` 5.10.1, `@vercel/detect-agent` 2.0.0 and `@vercel/firewall` 2.0.0 carry no provenance (vercel/vercel#17408), so `trustPolicy: no-downgrade` rejects them and the `@vercel/*` releases `workflow` pulls in until they are 30 days old. The maintainers approved exact-version `trustPolicyExclude` entries for them on 2026-12-13 (decision 0087); `pnpm-workspace.yaml` lists each with its drop date. `@vercel/detect-agent` 1.2.8 and later detect GitHub Copilot from `COPILOT_CLI` and `COPILOT_AGENT_SESSION_ID`, and `src/cli/core/agent.ts` follows it.

Why a lockfile entry exists: `pnpm why <name>`; never open `pnpm-lock.yaml` to answer it.
