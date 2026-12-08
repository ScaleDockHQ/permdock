# 0100. better-supabase 0.102.0 is the catalog pin and skips the release age; the floor stays 0.100.0

- Status: accepted
- Date: 2026-12-08
- Amends: [0093](./0093-better-supabase-0-101-0-pin-and-release-age.md)

## Context

better-supabase 0.102.0 reached npm at 17:53 UTC on 2026-12-08 (the registry's `time` entry for the version). Its doctor rule BS428 reads a permission literal in parentheses or with chained casts, as Postgres stores it in `pg_policies` (better-supabase #1286). With 0.101.0 and older, BS428 reported `quote_overviews`, whose policy passes `'quotes.list'::text` to `permdock.permitted_organization_ids_by_permission`, as a tenant-shared table with row-level reads, so the example ignored BS428 and lost the check on every table. BS716 now reports the empty folders `supabase stack destroy` leaves at info severity (better-supabase #1277), so `doctor --fail-on warning` passes on a CI runner without ignoring it. The approvals block records `decidedBy` and `comment` in its outbox payloads, which changes the example's generated approvals functions.

## Decision

- The catalog pins better-supabase 0.102.0. Its peer and dependency ranges match 0.101.0, except that `jose` is now a direct dependency (`^6.2.0`), which the example already installs. No other pin moves.
- The peer floor stays `>=0.100.0` and `better-supabase-floor` keeps aliasing 0.100.0 (decision 0094). `authorizationProvider` fills no field 0.102.0 adds, and the BS428 fix is in the doctor, not in what the provider emits.
- `minimumReleaseAgeExclude` lists `better-supabase@0.102.0` only. The `better-supabase@0.100.0` entry is gone because 0.100.0 is older than 24 hours. The `better-supabase@0.101.0` entry is gone because the lockfile no longer resolves 0.101.0. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- The example's doctor config no longer ignores BS428 and BS716.

## Consequences

Remove the better-supabase exclude 24 hours after 0.102.0's publish time, after 2026-12-09 17:53 UTC.

On a developer machine that still holds stacks of removed checkouts, BS716 warns and `supabase:check` fails until `better-supabase dev stack prune` runs. That is the doctor's own advice, and CI runners start without such stacks.

## Alternatives considered

- Wait for the 24-hour age: the example would keep ignoring BS428 on every table until tomorrow, and the PermDock release that follows would wait with it.
- Raise the floor to 0.102.0: the provider needs nothing 0.102.0 adds, so adopters on 0.100 and 0.101 would upgrade for no PermDock reason.
