# 0088. turbo 2.11.14 skips the one-day release age

- Status: accepted
- Date: 2026-12-06

## Context

`minimumReleaseAge` is 1440 minutes and AGENTS.md says never to lower it. turbo 2.11.14 was published on 2026-12-06 at 08:17 UTC, and the owner asked for every ScaleDock repository to move to it on the same day, so the owner's applications, better-supabase and PermDock run the same turbo.

## Decision

The catalog pins `turbo` and `eslint-plugin-turbo` at 2.11.14, and `pnpm-workspace.yaml` lists `turbo`, `eslint-plugin-turbo` and the six `@turbo/*` platform binaries at exactly 2.11.14 under `minimumReleaseAgeExclude`. The gate itself is unchanged.

## Consequences

For one day the repository installs a turbo release younger than the gate. The exclude names exact versions only. Drop the entries after 2026-12-07 08:17 UTC, when the release passes the gate on its own; `minimumReleaseAgeExcludePrune` does not remove them while they still resolve.

## Alternatives considered

Waiting one day for the release age. The owner chose to move now.
