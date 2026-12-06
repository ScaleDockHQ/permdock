# 0086. better-supabase 0.95.0 is the catalog pin and skips the release age; the floor stays 0.87.0

- Status: accepted; the release-age exclude has expired, and 0.95.0 stays the catalog pin
- Date: 2026-12-02
- Amends: [0084](./0084-better-supabase-0-92-0-pin-and-release-age.md)

## Context

better-supabase 0.95.0 reached npm at 09:40 UTC on 2026-12-02 (`pnpm view better-supabase time`). It adds passkey sign-in (`startPasskeySignIn`, `finishPasskeySignIn`), `createPasskeyController`, MFA recovery codes on `createMfaController` and `createStepUpController`, idempotent Server Actions and Realtime replay. PermDock's Supabase MFA and passkey support ([0085](./0085-supabase-amr-and-assurance-in-rls.md)) is documented against these flows, and the examples should run the release apps install.

## Decision

- The catalog pins better-supabase 0.95.0.
- The peer floor stays `>=0.87.0` and `better-supabase-floor` keeps aliasing 0.87.0: nothing in `permdock/better-supabase` or `permdock/supabase` needs an API newer than 0.87.0; the assurance mapping reads the token only.
- better-supabase 0.95.0 raises its peer floors, so the catalog follows: `hono` 4.13.23, `svelte` 5.59.2, `@sveltejs/kit` 3.4.1, and `@nestjs/common`, `@nestjs/core` and `@nestjs/platform-express` 12.6.3. `oxc-parser` moves to 0.160.0, the version better-supabase installs, so an app keeps one copy (`tests/package/parser-pins.test.ts`). Each of these is older than `minimumReleaseAge`.
- `minimumReleaseAgeExclude` lists `better-supabase@0.95.0` instead of `better-supabase@0.92.0`, whose date has passed. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.

## Consequences

Remove the better-supabase exclude 24 hours after 0.95.0's publish time.

## Alternatives considered

- Wait for the 24-hour age: the examples and integration tests would keep testing 0.92.0 while apps adopt passkeys on 0.95.0.
- Raise the floor to 0.95.0: adopters on 0.87 to 0.94 would have to upgrade for no API PermDock uses.
