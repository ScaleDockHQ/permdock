---
"permdock": patch
---

`--local` finds the stack of a project whose Supabase config turns the stack backend on as `[experimental.stack] enabled = true` as well as `[experimental] stack = true`: it sets `SUPABASE_EXPERIMENTAL_STACK=1` for `supabase status` when the variable is unset. The repository now tests against Supabase CLI 3.5.0.
