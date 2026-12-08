---
"permdock": minor
---

`authorizer()` in `permdock/better-supabase` reads three inputs of better-supabase 0.100.0. With `runtime.sessionKey` the checks of one request scope share an instance keyed on the session and the claims' `sub`, `act` and `iat` instead of the whole claims. `context.untrusted: true` is passed to `decide` as `untrusted`, so an approval policy with `untrusted: true` answers `approval-required`. An `action` and `key()` accept a permission key of the policy, so `createAgentRuntime({ authorizer })` and `agentPermittedTools` decide each tool; before, every tool with a permission was denied. The peer floor stays 0.87.0.
