---
"permdock": patch
---

`SUPABASE_AMR` gains `recovery`, `emailSignup` (`email/signup`) and `emailChange` (`email_change`), the three methods Supabase Auth writes into the `amr` claim after a recovery, sign-up confirmation or email change link in the PKCE flow. auth-js's `AMRMethod` type lacks them (supabase/supabase-js#3046). Unknown methods still reach `principal.assurance.amr` as written.
