# 0097. How PermDock uses each official Supabase package

- Status: accepted
- Date: 2026-12-08

## Context

PermDock talks to Supabase from three places: the runtime entries (`permdock/supabase` and its middleware), the CLI, and the code `permdock init` and the preset builder write into an app. Invariant 12 keeps the runtime entries on `@standard-schema/spec` alone, with framework SDKs as optional peers. A review of where PermDock restated an official Supabase type or rebuilt a Supabase API found three structural types with no pin, an `amr` list that had drifted from auth-js, a doctor estimate of the `@supabase/ssr` cookie chunker with no pin, and a preset that built its own supabase-js clients and JWKS check instead of using `@supabase/server`.

## Decision

Each official package has one of four roles.

- Runtime import, optional peer. `@supabase/middleware` is imported by `permdock/supabase/middleware`, which is only useful inside that middleware chain. No other runtime entry imports a Supabase package.
- CLI, loaded lazily from the app. `@supabase/pg-delta` and `@supabase/pg-topo` are optional peers that `permdock rls verify` and doctor resolve from the app, so the version the app plans with is the version PermDock checks against.
- Generated code only. `@supabase/server`, `@supabase/ssr` and `@supabase/supabase-js` appear in the files `permdock init` and the preset builder write, and in the install line they print. A Supabase session outside Next.js is `verifyAuth` from `@supabase/server/core`, and a Supabase backend reads through `createAdminClient()`. PermDock does not hand-write a JWKS check, a client factory or an environment reader for these. `tests/preset/preset.test.ts` typechecks every generated variant against the pinned packages.
- Dev-time type pins only. PermDock keeps structural types (`SupabaseRpcClient`, `SupabaseClaimsClient`, `SupabasePostgres`, `SupabaseJwtClaims`) and two value lists (`SUPABASE_AMR`, `REGISTERED_CLAIMS`) so the runtime entries do not depend on supabase-js. `tests/supabase/official-types.test.ts` holds each one to the official export (`SupabaseClient`, the `createServerClient` return type, `PostgresApi`, `JWTClaims`, `AuthMode`, auth-js `JwtPayload` and `AMRMethod`), and `tests/cli/doctor-perf-cookie.test.ts` holds the PD110 cookie estimate to `MAX_CHUNK_SIZE` and `createChunks`. `@supabase/pg-parser` is a dev dependency for the parser agreement test only.

Where the auth server and auth-js disagree, the auth server wins and the test names the gap. `SUPABASE_AMR` follows `AuthenticationMethod.String` in supabase/auth: it writes `passkey`, which auth-js 2.120 does not list, and `totp` for a TOTP step, never the `mfa/totp` auth-js also lists.

## Consequences

A supabase-js, `@supabase/server` or `@supabase/ssr` release that changes a shape PermDock restates fails the type pins, and the fix is a PermDock change in the same pull request as the catalog bump. A new structural Supabase type needs a pin in the same change. Moving a package between roles needs a new decision.

## Alternatives considered

- Import the official types in the runtime entries. Rejected: it would make supabase-js a required dependency of every app that uses `permdock/supabase`, against invariant 12.
- Keep the preset's own clients. Rejected: `@supabase/server` already reads the environment, caches the JWKS and sets the client options a server needs, and a copy drifts.
