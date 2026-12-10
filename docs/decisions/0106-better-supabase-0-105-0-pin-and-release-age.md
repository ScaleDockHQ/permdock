# 0106. better-supabase 0.105.0 is the catalog pin and skips the release age; the floor stays 0.104.0

- Status: superseded by 0107
- Date: 2026-12-09
- Amends: [0105](./0105-better-supabase-0-104-0-floor-pin-and-release-age.md) (the catalog pin; the floor stays)

## Context

better-supabase 0.105.0 reached npm at 11:52 UTC on 2026-12-09 (the registry's `time` entry for the version). Its changes that PermDock could see:

- About 300 functions of the inventory, banking, accounting, ledger, payroll-export, funding and imports blocks now answer a record of an organization the caller cannot read exactly like a missing id: a not-found hint with SQLSTATE `P0002`, or `null` and `false` where a missing id already gave those, instead of the block's forbidden hint with `42501`.
- Doctor reports BS252 (info) when a check stops at its limit or cannot read what it needs, and the JSON report carries `incomplete` and `summary.incomplete`. Doctor also adds BS125 for a definer function that answers a missing record before it refuses the caller.
- The imports block takes new options and resolves a batch item's `refs` within the item's scope.

None of these touch a function, field or rule PermDock generates or reads. The example's SQL modules are unchanged under `better-supabase upgrade --check`, its generated files pass their checks, and no PermDock test asserts a forbidden answer from a block that 0.105.0 changes. The unit suites and the integration and bench suites that run against better-supabase pass without a changed expectation.

## Decision

- **The catalog pins better-supabase 0.105.0.** `minimumReleaseAgeExclude` adds `better-supabase@0.105.0` and keeps `better-supabase@0.104.0`, which `better-supabase-floor` still installs. `minimumReleaseAge` stays at 1440.
- **The peer floor stays `>=0.104.0`, and `better-supabase-floor` still aliases 0.104.0**, under the rule of decision 0094: `authorizationProvider` emits no field and PermDock reads no symbol that 0.105.0 adds. CI keeps testing the provider against 0.104.0's config schema.

## Consequences

- Remove the `better-supabase@0.105.0` exclude after 2026-12-10 12:00 UTC, and the `better-supabase@0.104.0` exclude after 2026-12-10 06:46 UTC.
- An app on 0.104.0 keeps working with this PermDock release. An app that moves to 0.105.0 sees the block answers above; PermDock does not depend on them.

## Alternatives considered

- **Raise the floor to 0.105.0.** Nothing in PermDock needs it, and decision 0094 raises the floor only for a field or symbol the provider uses.
- **Wait for the 24-hour age.** The pin would trail the release by a day, and CI would test a version adopters are already moving away from.
