# 0098. The CLI reads the Supabase config without `@supabase/config`

- Status: accepted
- Date: 2026-12-08

## Context

Doctor and `generate` read about ten keys of the Supabase project config: `jwt_expiry`, the schema and seed paths, the exposed schemas, the Postgres major, the driver, the access token hook, `[experimental.pgdelta]` and the stack flag. The reader in `src/cli/supabase-config.ts` is synchronous, reads `config.toml` with smol-toml and `config.json` or `config.jsonc` with a small JSONC reader, follows the CLI's file order, and resolves `env(NAME)` values. Fourteen modules, most of them doctor rules, call it synchronously.

`@supabase/config` 1.14.1 is the CLI's own reader. It needs `effect`, `@effect/platform-node` or `@effect/platform-bun` at `>=4.0.0-rc.111 <5` as peers, release candidates of about 57 MB, and its loader is asynchronous. better-supabase uses it as an optional peer with a smol-toml fallback (its decision 1171).

## Decision

PermDock keeps its synchronous reader and does not load `@supabase/config`, even as an optional peer. `tests/cli/supabase-config.test.ts` covers `config.toml`, `config.json` and `config.jsonc`, the refusal when both JSON files exist, and `env()` values.

## Consequences

A key the Supabase CLI renames or moves needs a change here, found through the doctor tests on the CLI pin. Revisit when `@supabase/config` ships a synchronous reader or a build without Effect peers, or when PermDock needs a key whose meaning depends on the CLI's own defaults.

## Alternatives considered

- Optional peer with a fallback, as better-supabase does. Rejected: the reader would turn asynchronous across every doctor rule that reads the config, for a result that equals the fallback on the keys PermDock reads, and two parsers would give two answers for the same file when the peer is present.
- A direct dependency. Rejected: it would add Effect release candidates to every install.
