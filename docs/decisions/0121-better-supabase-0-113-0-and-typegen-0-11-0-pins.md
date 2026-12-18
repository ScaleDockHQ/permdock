# 0121. better-supabase 0.113.0 and postgrest-typegen 0.11.0 are the catalog pins and skip the release age

- Status: superseded by 0122 (2026-12-18)
- Date: 2026-12-16
- Amends: [0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md) (the catalog pin; the peer floor stays 0.109.0)

## Context

better-supabase 0.113.0 reached npm at 08:49 UTC on 2026-12-16 and `@supabase/postgrest-typegen` 0.11.0 at 11:31 UTC (the registry's `time` entries), so both are younger than `minimumReleaseAge`. Both carry provenance.

From 0.112.0 better-supabase sends an agent's `tools` and `readOnly` in `context.actor`, which PermDock's `authorizer` already reads. An in-app agent run is read-only unless it passes `write: true`. From 0.113.0 a block leaves the grants of a table in `database.expose` to the app.

better-supabase 0.113.0 is tested against typegen 0.9.0 and accepts `>=0.9.0`. `better-supabase gen` prints a notice for another version and does not fail on it.

## Decision

- The catalog pins better-supabase 0.113.0 and typegen 0.11.0. Typegen is a dev dependency of the example only; no published package installs it.
- `minimumReleaseAgeExclude` lists those two exact versions. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- The peer floor and `better-supabase-floor` stay 0.109.0. Without `readOnly` from better-supabase, the policy delegation limits the agent, as before.
- The example grants `select` on `organization_memberships` in its own schema file.

## Consequences

Remove the better-supabase exclude after 2026-12-17 08:50 UTC and the typegen exclude after 2026-12-17 11:32 UTC.

The typegen notice stays until a better-supabase release is tested against 0.11.0. The types typegen 0.11.0 generates for the example are identical to those of 0.9.0.

## Alternatives considered

- Wait for the release age: both pins would follow a day later in a second pull request.
- Keep typegen at 0.9.0: no notice, and the pin falls two releases behind.
- Raise the floor to 0.112.0: `authorizer` works without the new fields.
