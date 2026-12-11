# 0085. Supabase `amr` fills `principal.assurance`, and RLS compiles assurance grantees on Supabase

- Status: accepted
- Date: 2026-12-02

## Context

`subjectFromSupabase` copied only `aal` into `principal.assurance.acr`. Supabase's `amr` claim is a list of `{ method, timestamp }` objects whose methods are Supabase's own names (`password`, `passkey`, `totp`, `mfa/webauthn`, `mfa/phone`, `mfa/recovery_code`), not RFC 8176 values, so it was left out. That meant `assurance({ amr })` and `assurance({ maxAge })` could never be met by a Supabase session, and a policy could not require a passkey sign-in or a recent step-up. better-supabase 0.95.0 adds passkey sign-in and recovery codes, so apps now produce those methods.

`rls generate` refused every `assurance()` grantee because Postgres could not see it. On Supabase it can: `auth.jwt()` carries `aal` and `amr`.

## Decision

- `subjectFromSupabase` copies each `amr[].method` into `principal.assurance.amr` as Supabase names it, adds RFC 8176 `mfa` when `aal` is `aal2`, keeps plain string entries a custom hook wrote, and sets `principal.assurance.authTime` to the latest `amr[].timestamp`. `supabaseAssurance(claims)` is the exported mapping.
- `permdock/supabase` exports `supabaseMfa({ maxAge? })` (`acr: aal2`), `supabasePasskey({ maxAge? })` (`amr: passkey`), `supabaseRecentSignIn({ maxAge })` (any method within `maxAge`) and `SUPABASE_AMR`.
- On the supabase dialect, an `assurance()` grantee on an `allow` compiles: each table policy for the grant also calls `permdock_assurance_met(acr, amr, max_age)`, a `stable` SQL function in the helper schema that reads `auth.jwt()` the way `subjectFromSupabase` does. It is emitted only when a policy calls it, and `anon` cannot execute it.
- Assurance grants count as conditioned keys, like a validity window: `authorize()` and `permitted_*_ids()` do not check them, and a hand-written policy adds the helper call itself.
- An assurance grantee on a `deny`, in the `neon` or `guc` dialect, or in PowerSync streams still fails with the permission named.

## Consequences

- A Supabase subject at `aal2` now has `amr: ["mfa", ...]` where it had none. A grant that required an `amr` value Supabase also emits (`otp`, `mfa`) can now be met by a Supabase session; that is the intent of the requirement, and the changeset says so.
- Supabase's method names are not RFC 8176 values. A policy shared across providers that asks for `hwk` is not met by a Supabase passkey; it uses `supabasePasskey()` on Supabase.

## Alternatives considered

- Translate Supabase methods to RFC 8176 values (`passkey` to `hwk`): a passkey can be synced, which RFC 8176 calls `swk`, so the mapping would claim more than the token says.
- Keep assurance out of RLS: apps that require MFA for a write would have to repeat the check in every hand-written policy, and the database would accept the write from a token without the step-up.
