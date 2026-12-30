# 0124. better-supabase 0.121.0 is the peer floor and catalog pin, and shared floors align

- Status: accepted
- Date: 2026-12-21
- Supersedes: [0123](./0123-better-supabase-0-118-0-pin.md) (the peer floor, catalog pin and release-age exclude)
- Amends: [0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md) (the peer floor and catalog pin), [0031](./0031-tests-outside-root-vitest-projects.md) (retires `tests/nest-11`)
- Amended by: [0125](./0125-better-supabase-0-129-0-pin.md) (the catalog pin is 0.129.0, 2026-12-29), [0126](./0126-better-supabase-0-131-0-pin-and-floor.md) (the peer floor and catalog pin are 0.131.0, 2026-12-30)

## Context

better-supabase 0.121.0 reached npm at 21:19 UTC on 2026-12-20 (the registry's `time` entry), so it is younger than `minimumReleaseAge`. Its npm attestation carries SLSA v1 provenance. Releases 0.119.0 and 0.120.0 were never published to npm.

`authorizationProvider` emits `delegation.clients` when `rls.tokenScopes` is enabled. `config-v1.json` in better-supabase 0.118.0 validates `delegation` as a strict object with `scopes` and `interactiveOnly` only, so it rejects `delegation.clients`. better-supabase 0.121.0 is the first published release whose config schema accepts `delegation.clients`, alongside `doctor.cwd` and generator API v3. Under [decision 0094](./0094-better-supabase-0-100-0-floor.md) and [decision 0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md), the peer floor moves to 0.121.0.

better-supabase 0.121.0 pins `oxc-parser` 0.163.0, and the two repositories also drifted on shared NestJS, oRPC, Eve, Workflow, React Native, Metro and Babel pins. Keeping NestJS 11 support required a dedicated `tests/nest-11` workspace and `nest11` catalog even though better-supabase and the docs already require NestJS 12.

## Decision

- The peer floor (`catalogs.peers.better-supabase`), `better-supabase-floor` and the catalog pin move to `0.121.0`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.121.0` only and drops the expired 2026-12-20 excludes. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- `oxc-parser` moves to `0.163.0` to match `better-supabase@0.121.0`.
- Shared catalog pins and peer floors align with better-supabase: `@nestjs/*` moves to `12.7.3` with peer floor `>=12.7.3` (retiring `tests/nest-11` and `catalogs.nest11`), `@orpc/server` peer floor moves to `>=2.0.0-beta.55`, `eve` peer floor moves to `>=1.21.0`, `workflow` peer floor moves to `>=5.13.1`, `@react-native/metro-config` moves to `0.88.2` to match `react-native` `0.88.2`, and `@babel/core` aligns on `7.29.13` with `@types/babel__core` `7.20.5` so Next.js and Expo resolve one Babel 7 line.
- The `effect` 3.22.6 security override is scoped to `"@prisma/config>effect"` rather than a top-level catalog entry, because Prisma 7's config loader cannot run on Effect 4 while better-supabase uses Effect 4.2.1. `@opentelemetry/api` stays at `1.10.0` in PermDock while better-supabase stays at `1.9.1` because `@supabase/lite` 0.11 pulls `@opentelemetry/core` 2 (`<1.10.0`).

## Consequences

Remove the `better-supabase@0.121.0` release-age exclude after 2026-12-21 21:20 UTC. Consumers on better-supabase 0.118 or earlier, or on NestJS 11, must upgrade before adopting the next `permdock` release.

## Alternatives considered

- Keep the 0.118.0 peer floor: `authorizationProvider` emits `delegation.clients` when `rls.tokenScopes` is on, which fails config schema validation on 0.118.0.
- Keep `tests/nest-11`: maintains an extra workspace and catalog for a major version better-supabase and the Nest adapter docs already dropped.
- Wait 24 hours for `better-supabase@0.121.0`: delays upgrading PermDock and downstream apps on the day after publication.
