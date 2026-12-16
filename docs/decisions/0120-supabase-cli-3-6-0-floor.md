# 0120. Supabase CLI 3.6.0 is the supported floor and the pin

- Status: accepted
- Date: 2026-12-16
- Supersedes: [0119](./0119-supabase-cli-3-6-0-pin.md)
- Amends: [0078](./0078-supabase-cli-floor-without-a-ci-job.md) (the floor no longer follows better-supabase's BS710)

## Context

The floor was 3.2.0 and CI ran only the 3.6.0 pin, so an adopter found what broke on 3.2.0 to 3.5.0. Three parts of the CLI existed only for those releases: `--local` read the project config for the stack flag and set two variables, the config reader accepted two forms of the flag, and `rls verify --advisors` fell back to `supabase db advisors`.

Checked on 3.6.0 with a running native stack: `supabase status` finds the stack from `[experimental.stack] enabled = true` without a variable, also from a subdirectory. A stack started with `SUPABASE_EXPERIMENTAL_STACK_ENABLED=1` alone is found only with that variable. The boolean `[experimental] stack = true` still selects the stack engine and prints a deprecation warning.

## Decision

- The floor is 3.6.0, the catalog pin. PD136 warns below it, and `--local` and `--advisors` name it when the CLI does not answer.
- `--local` no longer reads the project config. It runs `supabase status`, then once more with `SUPABASE_EXPERIMENTAL_STACK_ENABLED=1` when no stack is found and the caller did not set that variable. It neither sets nor reads `SUPABASE_EXPERIMENTAL_STACK`.
- PD136 also warns about a boolean `[experimental] stack` and prints the table form. It is a warning because 3.6.0 still honours the boolean.
- `rls verify --advisors` runs `supabase issues` only.
- The test fixtures use the table form, written by `supabase config convert` 3.6.0.

## Consequences

The release that runs in CI is the oldest one supported, so no untested release is claimed. PD136 and better-supabase's BS710 (3.3.0 in 0.111.0) name different floors until better-supabase raises its own. A project on both follows the higher one, which satisfies both doctors.

When a later Supabase CLI refuses the boolean form, the CLI's own error replaces that half of PD136.

## Alternatives considered

- Keep the floor at BS710's version, as 0078 has it: the code for older CLIs stays, untested.
- A hard error for the boolean form: `--local` would refuse a project whose stack the CLI finds.
- A new doctor code for the boolean form: it has the same cause and the same fix, moving to the supported Supabase CLI.
