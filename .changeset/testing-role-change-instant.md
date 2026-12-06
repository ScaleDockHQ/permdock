---
"permdock": minor
---

`permdock/testing` adds `roleChangeFixture(memberships?)`, a membership source with a per-principal version and a refresh trigger that fires on `change(principal, memberships)`, and `checkInstantGate({ page, instant, navigate, shows, settle? })`, which reads a gate in the prefetched shell and once the request answered, and throws when the shell showed content the request hid.
