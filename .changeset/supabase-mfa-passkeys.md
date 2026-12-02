---
"permdock": minor
---

Supabase sessions now carry their MFA and passkey state into PermDock: `subjectFromSupabase` copies each `amr` method (`password`, `passkey`, `totp`, `mfa/webauthn` and the rest) into `principal.assurance.amr`, adds `mfa` at `aal2`, and sets `authTime` from the latest `amr` timestamp, so `assurance({ amr, maxAge })` works on Supabase. `supabaseMfa()` and `supabasePasskey()` from `permdock/supabase` build the grantees, and `rls generate` compiles them on the supabase dialect through a new `permdock_assurance_met()` helper, so the database refuses a write from a session without the step-up. A Supabase subject at `aal2` now has `amr: ["mfa", ...]` where it had none.
