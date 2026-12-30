# 0125. better-supabase 0.129.0 is the catalog pin, and the CLI contract test reads the peer floor

- Status: accepted
- Date: 2026-12-29
- Amended by: [0126](./0126-better-supabase-0-131-0-pin-and-floor.md) (the catalog pin, peer floor, release-age exclude and contract test package, 2026-12-30)
- Amends: [0124](./0124-better-supabase-0-121-0-pin-and-aligned-floors.md) (the catalog pin and release-age exclude), [0068](./0068-cli-contract-3.md) (the package the contract test reads)

## Context

better-supabase 0.129.0 reached npm at 09:57 UTC on 2026-12-29 (the registry's `time` entry), so it is younger than `minimumReleaseAge`. It was published through trusted publishing with provenance.

`authorizationProvider` emits no field that 0.121.0 rejects, so the rule of [decision 0094](./0094-better-supabase-0-100-0-floor.md) does not move the peer floor.

better-supabase 0.128.0 replaced the error document of its CLI contract 3: `reason` is now `error.code` (`CLI.CONFIG_NOT_FOUND`), and `message`, `next` and `retryable` moved under `error`. It also dropped the version from its schema file names, so `config-v1.json` is `config.json` and `cli-result-v2.json` is `cli-result.json`. PermDock's `--json` output still follows contract 3.

0.129.0 peers on `eve >=1.29.0 <2`.

## Decision

- The catalog pin moves to `0.129.0`. The peer floor and `better-supabase-floor` stay on `0.121.0`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.129.0` only. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- The `eve` catalog pin moves to `1.29.0`. PermDock's own `eve` peer floor stays `>=1.21.0`.
- `packages/permdock/tests/better-supabase/cli-contract.test.ts` reads `better-supabase-floor`, the last pinned release that ships contract 3. `permdock --json` keeps printing `cli-result-v2`.

## Consequences

Remove the `better-supabase@0.129.0` release-age exclude after 2026-12-30 09:58 UTC. An agent that drives both CLIs reads two error formats once the app installs better-supabase 0.128.0 or later. Following the new format breaks scripts that read `permdock --json`, so it needs its own RFC issue and decision.

## Alternatives considered

- Move `permdock --json` to the new error document in this change: a breaking wire format change inside a dependency bump.
- Wait 24 hours for the release age: delays the PermDock release that carries this pin.
