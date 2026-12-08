---
"permdock": minor
---

The `@permdock` registry adds four recipes: `api-key-form` over `credentialPermissions`, `consent-screen` over `describeConsent`, `connected-apps` over `ConnectedClientSource` and `plan-preview` over `decidePlan`. `access-summary` takes `undefined` while the summary loads and an `error` with a `retry` control.

`permdock init --feature api-keys` writes `readKeyPermissions()` in `keys.ts` and asks for `@permdock/api-key-form`, and `--integration mcp` passes the operations to `createPermDock` in `mcp.ts`, so a tool may name an operation and `registerOperationTools` works.
