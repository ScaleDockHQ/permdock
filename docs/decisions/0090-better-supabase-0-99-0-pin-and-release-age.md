# 0090. better-supabase 0.99.0 is the catalog pin and skips the release age; the floor stays 0.87.0

- Status: accepted
- Date: 2026-12-07
- Amends: [0089](./0089-better-supabase-0-98-0-pin-and-release-age.md)

## Context

better-supabase 0.99.0 reached npm at 11:19 UTC on 2026-12-07 (`pnpm view better-supabase time`). Its API key scope check calls a new `better_supabase.can_reach`, which answers through the provider's new `functions.idsReaching` slot when one is set. `authorizationProvider` fills that slot from `reachable_<root>_ids_by_permission`, so a key may carry a permission its creator reaches through a share. The type of the slot comes from better-supabase's `AuthorizationFunctions`, so the provider only compiles against 0.99.0.

## Decision

- The catalog pins better-supabase 0.99.0. Its peer and dependency ranges match 0.98.0, so no other pin moves.
- The peer floor stays `>=0.87.0` and `better-supabase-floor` keeps aliasing 0.87.0. An older release ignores `functions.idsReaching` and keeps checking API key scopes with `can()`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.99.0` in place of `better-supabase@0.98.0`, which the lockfile no longer resolves. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.

## Consequences

Remove the better-supabase exclude 24 hours after 0.99.0's publish time, after 2026-12-08 11:19 UTC.

## Alternatives considered

- Wait for the 24-hour age: the provider would not compile until then, and an adopter's API key tests on editor shares would stay red.
- Raise the floor to 0.99.0: adopters on 0.87 to 0.98 would have to upgrade for a slot they may not need.
