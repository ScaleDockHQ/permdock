# 0094. better-supabase 0.100.0 is the peer floor, checked against its own config schema

- Status: accepted
- Date: 2026-12-08
- Amended by: [0105](./0105-better-supabase-0-104-0-floor-pin-and-release-age.md) (the floor is 0.104.0, 2026-12-09)
- Supersedes: the floor parts of [0080](./0080-better-supabase-0-87-0-floor-and-release-age.md), [0090](./0090-better-supabase-0-99-0-pin-and-release-age.md), [0092](./0092-better-supabase-0-100-0-pin-and-release-age.md) and [0093](./0093-better-supabase-0-101-0-pin-and-release-age.md)

## Context

`authorizationProvider` fills `functions.idsReaching` and `versions.bump`. better-supabase validates `auth.authorization` with strict objects, so a release that does not list a key rejects the whole config with "Invalid key". `idsReaching` is listed from 0.99.0 and `bump` from 0.100.0 (`src/cli/config-schema.ts` and `src/cli/block-config-schema.ts` at the `better-supabase@0.99.0` and `better-supabase@0.100.0` tags). The peer range said `>=0.87.0`, so a project on 0.87.0 to 0.99.x that installed the next `permdock` could not load its `better-supabase.config.ts`. Decisions 0090 and 0092 stated that an older release ignores the two fields; it does not.

`tests/better-supabase/peer-floor.test.ts` compared imported export names with the floor's type declarations only. It could not see a provider field the floor's config schema refuses.

better-supabase 0.100.0 reached npm at 17:18 UTC on 2026-12-07 (`pnpm view better-supabase time`).

## Decision

- The peer floor is `>=0.100.0`, and `better-supabase-floor` aliases 0.100.0.
- `peer-floor.test.ts` validates `{ auth: { authorization: provider } }` against `better-supabase/schemas/config-v1.json`, the JSON Schema better-supabase publishes from the schema its CLI validates with, at the floor (`better-supabase-floor`) and at the catalog pin. The providers are built from the example's manifest and catalog and from the test fixture, with every option that fills an optional field turned on. A field the schema does not list fails the test, so a new provider field needs a floor at the release that accepts it.
- `minimumReleaseAgeExclude` lists `better-supabase@0.100.0` until its release age passes. `minimumReleaseAge` stays at 1440.

## Consequences

The changeset marks the floor as breaking: adopters upgrade better-supabase to 0.100.0 or later. Remove the 0.100.0 exclude after 2026-12-08 17:18 UTC. The `tenantFilters` and `isApproverMany` options keep their defaults; their documentation no longer names a release below the floor.

## Alternatives considered

- Emit `idsReaching` and `bump` only when the installed better-supabase accepts them: the provider would read the installed version at config load, and each new field would add another branch with its own test.
- Keep the floor and drop the two fields: API key scopes would fall back to `can()` per key and the authorization version bump to better-supabase's default, on every release.
- Validate with the type of `AuthorizationProvider` only: the type is the pin's, and `provider.test-d.ts` already checks it; it says nothing about what the floor accepts at run time.
