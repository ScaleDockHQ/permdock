# 0126. better-supabase 0.131.0 is the peer floor and catalog pin

- Status: accepted
- Date: 2026-12-30
- Amends: [0125](./0125-better-supabase-0-129-0-pin.md) (the catalog pin, peer floor, release-age exclude and contract test package), [0124](./0124-better-supabase-0-121-0-pin-and-aligned-floors.md) (the peer floor), [0068](./0068-cli-contract-3.md) (the package the contract test reads)

## Context

better-supabase 0.131.0 reached npm at 12:24 UTC on 2026-12-30 (the registry's `time` entry), so it is younger than `minimumReleaseAge`. It was published through trusted publishing with provenance. The maintainer approved taking it before its release age and raising the peer floor to it.

`authorizationProvider` emits no field that 0.121.0 rejects, so the rule of [decision 0094](./0094-better-supabase-0-100-0-floor.md) does not require a new floor. Raising it leaves one better-supabase release to support and test: the one the example app and its database run on.

better-supabase 0.128.0 replaced the error document of its CLI contract 3, which `permdock --json` still prints. The contract test read `better-supabase-floor`, and the new floor no longer ships `cli-result-v2.json`.

## Decision

- The catalog pin, the peer floor (`catalogs.peers.better-supabase`) and `better-supabase-floor` move to `0.131.0`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.131.0` only and drops the expired 0.129.0 exclude. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- `better-supabase-contract-3`, a dev dependency alias of `better-supabase@0.121.0`, holds the contract 3 schema and `CliError` for `packages/permdock/tests/better-supabase/cli-contract.test.ts`. `permdock --json` keeps printing `cli-result-v2`.

## Consequences

Remove the `better-supabase@0.131.0` release-age exclude after 2026-12-31 12:25 UTC. Consumers on better-supabase 0.130 or earlier must upgrade before adopting the next `permdock` release. Drop `better-supabase-contract-3` when `permdock --json` moves to better-supabase's current error document.

## Alternatives considered

- Keep the 0.121.0 floor: still correct for the config schema, but it promises support for releases that only the schema test covers.
- Drop the CLI contract test: nothing would hold PermDock's reasons and exit codes to contract 3.
- Wait 24 hours for the release age: delays the PermDock release that carries this pin.
