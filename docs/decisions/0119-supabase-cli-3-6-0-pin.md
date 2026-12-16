# 0119. CI runs the Supabase CLI 3.6.0 pin; the floor stays 3.2.0

- Status: superseded by [0120](./0120-supabase-cli-3-6-0-floor.md)
- Date: 2026-12-15
- Supersedes: [0091](./0091-supabase-cli-3-5-0-pin.md)

## Context

The catalog pinned Supabase CLI 3.5.0. 3.6.0 was published on 2026-12-10, past `minimumReleaseAge`. It reads the table form `[experimental.stack] enabled = true` and prints a deprecation warning for `[experimental] stack = true` and `SUPABASE_EXPERIMENTAL_STACK`. It also adds `--exit-code` to `supabase db schema declarative sync`, which prints the missing SQL and exits 2 without writing a migration, and lets `supabase gen signing-key --append` create a missing keys file.

## Decision

- The catalog pin and `scripts/reference-app-stack.ts` are `supabase@3.6.0`. No `minimumReleaseAgeExclude` entry: the release is older than 1440 minutes.
- The two example configs use the table form, which 3.5.0 and older reject. The test fixtures keep the boolean form, so both shapes stay tested.
- `database.yml` checks the migrations with `--exit-code`, and the example's `scripts/signing-key.ts` no longer writes an empty array first.
- The supported floor stays 3.2.0, and PD136 still warns below it. `--local` keeps setting both stack variables, and `rls verify --advisors` keeps the `db advisors` fallback.
- The pgTAP scripts stay serial: `supabase test db --jobs 4` runs the example's ten files in one second instead of two.

## Consequences

A change that works on 3.6.0 and breaks on 3.2.0 to 3.5.0 is found by an adopter, not by CI. The examples need Supabase CLI 3.6.0. Drop `SUPABASE_EXPERIMENTAL_STACK` from `--local` when the floor reaches 3.6.0.

## Alternatives considered

- Keep the boolean form in the examples so they start on older CLIs: every command would print the deprecation warning, and an example is what a reader copies.
- Raise the floor to 3.6.0: nothing PermDock ships needs it.
