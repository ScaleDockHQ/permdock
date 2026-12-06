# 0084. better-supabase 0.92.0 is the catalog pin and skips the release age; the floor stays 0.87.0

- Status: superseded by [0086](./0086-better-supabase-0-95-0-pin-and-release-age.md)
- Date: 2026-11-29
- Amends: [0083](./0083-better-supabase-0-91-0-pin-and-release-age.md)

## Context

better-supabase 0.92.0 reached npm at 16:37 UTC on 2026-11-29 (`pnpm view better-supabase time`). It adds the projects composite and the `debug.log` option of `createNext()`. PermDock's typecheck and its `better-supabase` and `supabase` test folders pass against it.

## Decision

- The catalog pins better-supabase 0.92.0.
- The peer floor stays `>=0.87.0` and `better-supabase-floor` keeps aliasing 0.87.0: nothing in `permdock/better-supabase` needs an API newer than 0.87.0.
- `minimumReleaseAgeExclude` lists `better-supabase@0.92.0` instead of `better-supabase@0.91.0`, whose date has passed. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.

## Consequences

Remove the better-supabase exclude from 16:38 UTC on 2026-11-30.

## Alternatives considered

- Wait for the 24-hour age: the examples and integration tests would keep testing an older release than the one apps install.
- Raise the floor to 0.92.0: adopters on 0.87 to 0.91 would have to upgrade for no API PermDock uses.
