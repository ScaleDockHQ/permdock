# 0123. better-supabase 0.118.0 is the peer floor and catalog pin and skips the release age

- Status: superseded by [0124](./0124-better-supabase-0-121-0-pin-and-aligned-floors.md)
- Date: 2026-12-19
- Supersedes: [0122](./0122-better-supabase-0-115-0-pin.md) (the catalog pin)
- Amends: [0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md) (the peer floor and catalog pin)

## Context

better-supabase 0.118.0 reached npm at 18:25 UTC on 2026-12-19 (the registry's `time` entry), so it is younger than `minimumReleaseAge`. It carries provenance.

For PermDock, 0.118.0 adds two contract surfaces used by this release: `authorizationProvider` emits `doctor.cwd` (which `config-v1.json` in 0.118.0 accepts and older schemas reject) and `betterSupabaseGenerator` targets better-supabase's generator API v3. Under the rule of [decision 0094](./0094-better-supabase-0-100-0-floor.md) and [decision 0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md), the peer floor moves to the first release whose config schema accepts every field `authorizationProvider` emits.

0.118.0 also defaults `int8` and `numeric` columns to string codecs, tracks generated files in `.better-supabase/gen-manifest.json`, and bumps the `usage` block from version 9 to 10 (durable metering leases). In `apps/examples/next-better-supabase`, `better-supabase upgrade`, `better-supabase add --adopt` and `gen` write the schema updates, data migration and manifest, and `visibleQuotes` converts `amount_minor` to `number`.

## Decision

- The peer floor (`catalogs.peers.better-supabase`), `better-supabase-floor` and the catalog pin move to `0.118.0`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.118.0` and drops the expired `0.115.0` exclude. `minimumReleaseAge` stays at 1440.
- The peer dependencies `better-supabase@0.118.0` requires (`@vercel/functions` 4.0.3, `eve` 1.18.0, `chat` and `@chat-adapter/*` 4.49.0, `workflow` 5.13.0) move up in the catalog. `@vercel/functions` 4.0.3 and its `@vercel/*` transitive packages without provenance join `trustPolicyExclude` with 30-day drop dates, matching [decision 0087](./0087-trust-policy-excludes-for-vercel-packages.md).

## Consequences

Remove the `better-supabase@0.118.0` release-age exclude after 2026-12-20 18:26 UTC.

## Alternatives considered

- Keep the 0.109.0 peer floor: `authorizationProvider` emits `doctor.cwd`, which fails config schema validation on 0.109.0, and `betterSupabaseGenerator` needs generator API v3.
- Wait 24 hours for the release age: blocks releasing PermDock and upgrading downstream consumers on the same day.
