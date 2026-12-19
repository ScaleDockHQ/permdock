---
"permdock": patch
---

`permdock/react-native` `nativeRefresh` now joins its channel or `versionSource` and signals a refresh when an app starts signed out and receives `SIGNED_IN` later, and `permdock/better-supabase` `blockApprovalPolicySource` also accepts a per-tenant client factory `(tenant) => client`.
