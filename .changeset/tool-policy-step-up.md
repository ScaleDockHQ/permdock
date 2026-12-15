---
"permdock": minor
---

`toolPolicy` in `permdock/better-supabase` supports step-up. When a token's OAuth scopes are all that keeps a tool call back, the refusal names the missing scope and better-supabase's `createMcp` sends an `insufficient_scope` challenge. Such a tool is now listed instead of hidden. Pass `policy` to ask for the coarse `oauthScopes` scope that covers the permission.
