# 0091. better-supabase 0.100.0 is the catalog pin and skips the release age; the floor stays 0.87.0

- Status: accepted
- Date: 2026-12-07
- Amends: [0090](./0090-better-supabase-0-99-0-pin-and-release-age.md)

## Context

better-supabase 0.100.0 reached npm at 17:18 UTC on 2026-12-07 (`pnpm view better-supabase time`). It adds the `partners` block, impersonation 4 session liveness (`support_tenant_id()`, `support_session_kind()`, `support_kind_allows_permission()`), the `{sessionKind}` template placeholder and `authorization.versions.bump`. `authorizationProvider` fills `versions.bump` from `permdock_bump_authz_version_for({users})` and the integration tests run the 0.100.0 `partners` and impersonation 4 blocks over PermDock's provider. The type of `versions.bump` comes from better-supabase's `AuthorizationVersions`, so the provider compiles against 0.100.0.

## Decision

- The catalog pins better-supabase 0.100.0. Its peer and dependency ranges match 0.99.0, so no other pin moves.
- The peer floor stays `>=0.87.0` and `better-supabase-floor` keeps aliasing 0.87.0. An older release ignores `versions.bump` and keeps reading `versions.function`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.100.0` in place of `better-supabase@0.99.0`, which the lockfile no longer resolves. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.

## Consequences

Remove the better-supabase exclude 24 hours after 0.100.0's publish time, after 2026-12-08 17:18 UTC.

## Alternatives considered

- Wait for the 24-hour age: the provider would not compile against `versions.bump` and the partner block integration tests could not run.
- Raise the floor to 0.100.0: adopters on 0.87 to 0.99 would have to upgrade for a slot they may not use.
