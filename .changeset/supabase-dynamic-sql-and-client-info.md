---
"permdock": minor
---

`permdock doctor` adds PD140, which reports a PL/pgSQL function in an exposed schema that runs a text parameter as SQL and that `anon` or `authenticated` can execute, and `rls verify --advisors` prints Splinter's lints 0031 and 0032 with PD140. `permdock init` and `generatePreset(preset, { clientInfo })` pass `via=permdock/<version>` in `X-Client-Info` through supabase-js's `global.clientInfo` (2.120 and later) in the Supabase clients `session.ts` and `permdock.ts` create.
