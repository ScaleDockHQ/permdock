---
"permdock": minor
---

`permdock openapi annotate --doc` supports an opt-in `openapi.annotate` config with `output: "entries"` to emit named, typed `Record<string, OperationEntry>` records with a relative `permissions` import, route handler inventory (`routes`, `routesBase`), configurable `onNoPermission`, `requireOperationId` and `handlerEnforcementScope` checks, and conflict detection against route JSDoc comments.
