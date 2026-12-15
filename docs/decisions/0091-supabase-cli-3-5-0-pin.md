# 0091. CI runs the Supabase CLI 3.5.0 pin; the floor stays 3.2.0

- Status: superseded by [0119](./0119-supabase-cli-3-6-0-pin.md)
- Date: 2026-12-07
- Supersedes: [0081](./0081-supabase-cli-3-4-0-pin.md)

## Context

The catalog pinned Supabase CLI 3.4.0. 3.5.0 was published at 17:05 UTC on 2026-12-01 (`pnpm view supabase time`), past `minimumReleaseAge`. 3.6.0 is still in beta. 3.5.0 drops Postgres 14 for local stacks and refuses a volume from another Postgres major; no config in this repository sets a major below 17. The 3.6.0 betas deprecate `[experimental] stack = true` for the table form `[experimental.stack] enabled = true`, which 3.5.0's config schema rejects.

## Decision

- The catalog pin and `scripts/reference-app-stack.ts` are `supabase@3.5.0`. No `minimumReleaseAgeExclude` entry: the release is older than 1440 minutes.
- The supported floor stays 3.2.0. PD136 still warns below 3.2.0. `database.yml` runs the catalog pin, as 0078 has it.
- `--local` reads the stack flag in both shapes and sets `SUPABASE_EXPERIMENTAL_STACK=1` for `supabase status` when either turns the stack on and the caller left the variable unset. The example and test configs keep `[experimental] stack = true`, the shape 3.5.0 reads.

## Consequences

A change that works on 3.5.0 and breaks on 3.2.0 to 3.4.0 is found by an adopter, not by CI. Move the example config to the table form when the pin reaches a stable release that writes it. Revisit the floor when better-supabase raises BS710.

## Alternatives considered

- Pin a 3.6.0 beta for the table form: the repository pins stable releases only.
