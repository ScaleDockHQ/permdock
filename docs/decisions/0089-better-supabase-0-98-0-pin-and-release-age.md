# 0089. better-supabase 0.98.0 is the catalog pin and skips the release age; the floor stays 0.87.0

- Status: accepted
- Date: 2026-12-06
- Amends: [0086](./0086-better-supabase-0-95-0-pin-and-release-age.md)

## Context

better-supabase 0.98.0 reached npm at 23:40 UTC on 2026-12-06 (`pnpm view better-supabase time`). Its doctor check BS430 now reads permission filters that take a `text[]` of keys and filters that take a tenant argument (`tenantArgument`). The new `tenantFilters` option of `authorizationProvider` lists PermDock's tenant-pure helpers with that argument, so BS430 checks the policies that call them. The examples and integration tests should run the release that reads them.

## Decision

- The catalog pins better-supabase 0.98.0.
- The peer floor stays `>=0.87.0` and `better-supabase-floor` keeps aliasing 0.87.0. `tenantFilters` is off by default, and an app on an older release that turns it on only gets entries its doctor ignores.
- better-supabase 0.98.0 raises its peer floors and pins, so the catalog follows: `@orpc/server`, `@orpc/client`, `@orpc/contract` and `@orpc/openapi` 2.0.0-beta.54, `@supabase/supabase-js` 2.120.0, `@supabase/server` 1.10.0, `@supabase/postgrest-typegen` 0.9.0 and `@supabase/pg-delta` 1.0.0-alpha.62. `oxc-parser` moves to 0.161.0, the version better-supabase installs, so an app keeps one copy (`tests/package/parser-pins.test.ts`). Each of these is older than `minimumReleaseAge`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.98.0`. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.

## Consequences

Remove the better-supabase exclude 24 hours after 0.98.0's publish time, after 2026-12-07 23:40 UTC.

## Alternatives considered

- Wait for the 24-hour age: the `tenantFilters` tests and examples would run against a doctor that ignores them.
- Raise the floor to 0.98.0: adopters on 0.87 to 0.97 would have to upgrade for an option they may not use.
