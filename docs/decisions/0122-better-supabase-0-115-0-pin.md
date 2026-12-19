# 0122. better-supabase 0.115.0 is the catalog pin and skips the release age

- Status: superseded by 0123 (2026-12-19)
- Date: 2026-12-18
- Supersedes: [0121](./0121-better-supabase-0-113-0-and-typegen-0-11-0-pins.md) (the catalog pin)
- Amends: [0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md) (the catalog pin; the peer floor stays 0.109.0)

## Context

better-supabase 0.115.0 reached npm at 07:34 UTC on 2026-12-18 (the registry's `time` entry), so it is younger than `minimumReleaseAge`. It carries provenance. PermDock skipped 0.114.0, which is old enough, and moves from 0.113.0 to 0.115.0 in one step.

For PermDock, 0.115.0 changes three things. Only people can decide a tool approval: the assistant answers 403 `ACTOR_APPROVAL_FORBIDDEN` to an API key, an OAuth client, an agent or the service role. Supabase CLI 3.6.0 is its minimum, so BS710 and PD136 (decision 0120) now name the same floor. It needs `@supabase/postgrest-typegen` 0.11.0 or later, the version the catalog already pins, so `better-supabase gen` prints no version notice.

In the example, `better-supabase upgrade` rewrites the `relations`, `automations`, `seeds` and `pgtap` files. The migration `20261218073712_better_supabase_0_115.sql` replaces four functions and changes no table. `gen` no longer writes `blockEventSchemas`, which nothing in this repository reads.

## Decision

- The catalog pins better-supabase 0.115.0.
- `minimumReleaseAgeExclude` lists that exact version. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- The better-supabase 0.113.0 and typegen 0.11.0 excludes of decision 0121 are gone, because both versions are now older than the release age.
- The peer floor and `better-supabase-floor` stay 0.109.0.

## Consequences

Remove the exclude after 2026-12-19 07:35 UTC.

## Alternatives considered

- Wait for the release age: the pin would follow a day later in a second pull request.
- Pin 0.114.0, which is old enough: the example would need a second upgrade and migration a day later.
