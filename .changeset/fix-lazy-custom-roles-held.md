---
"permdock": patch
---

`permdock/supabase` and `permdock/better-supabase` preserve `customRolesRead: "held"` and forward the held-role context through `definePermDock({ client })`, so requests holding only declared roles skip custom-role RPCs.
