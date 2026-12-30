---
"permdock": minor
---

Breaking: `permdock/better-supabase` raises its `better-supabase` peer minimum from `>=0.121.0` to `>=0.131.0`. Upgrade `better-supabase` to 0.131.0 or later, run `better-supabase upgrade`, then generate and apply a migration. better-supabase 0.128.0 changed the error format its own CLI prints; `permdock --json` keeps its format, so a script that reads both CLIs has to handle each.
