---
"permdock": minor
---

The new `rls.liveSessions` option adds a restrictive `<table>_live_session` policy to `approval_delegations`, `approval_policies` and `permdock_read_audit`, so a signed-out or expired Supabase session reads and writes nothing there. It calls `better_supabase.session_active()` (`'better-supabase'`, the default when the better-supabase config declares the sessions block) or `permdock_session_live()` (`'permdock'`).
