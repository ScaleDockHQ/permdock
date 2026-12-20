---
"permdock": patch
---

`getPermDockSync` and `getPermDock` do less work when building an instance, and `filter` searches fewer memberships for users in many tenants. Bundlers can drop snapshot decoding from server-only checks, and `permdock/react/lazy` defers the snapshot writer and role bundle expansion until the evaluator loads.
