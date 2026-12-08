# 0093. better-supabase 0.101.0 is the catalog pin and skips the release age; the floor stays 0.87.0

- Status: accepted
- Date: 2026-12-08
- Amends: [0092](./0092-better-supabase-0-100-0-pin-and-release-age.md)

## Context

better-supabase 0.101.0 reached npm at 08:11 UTC on 2026-12-08 (`pnpm view better-supabase time`). Its generated tenant, tag and audit read policies test membership with `column = any(array(select better_supabase.tenant_ids_with(...)))` instead of `column in (select ...)`, the form PermDock's own generated policies already use (PD146 to PD154). Its doctor adds BS246, which reports a hand-written policy still in the `in (select ...)` form, and BS247, which reports an array-form policy on a column no index leads with. The example's generated policies, its schema migration and the doctor run that CI gates on should come from the release that writes and checks that form, so both doctors read the same policy shape.

## Decision

- The catalog pins better-supabase 0.101.0. Its peer and dependency ranges match 0.100.0, so no other pin moves.
- The peer floor stays `>=0.87.0` and `better-supabase-floor` keeps aliasing 0.87.0. `authorizationProvider` fills no new slot: `tenant_ids_with` still delegates to `permitted_<root>_ids_by_permission`, and an older release keeps writing the `in (select ...)` form over the same helpers.
- `minimumReleaseAgeExclude` lists `better-supabase@0.101.0` in place of `better-supabase@0.100.0`, which the lockfile no longer resolves. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.

## Consequences

Remove the better-supabase exclude 24 hours after 0.101.0's publish time, after 2026-12-09 08:11 UTC.

## Alternatives considered

- Wait for the 24-hour age: the example would keep the `in (select ...)` policies that PermDock's own doctor already asks apps to drop, and its three hand-written policies would stay unchecked by BS246.
- Raise the floor to 0.101.0: the provider needs nothing 0.101.0 adds, so adopters on 0.87 to 0.100 would upgrade for no PermDock reason.
