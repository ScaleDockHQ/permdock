---
"permdock": minor
---

BREAKING: `permdock/better-supabase` needs better-supabase 0.100.0 or later (decision 0094). Migration: upgrade better-supabase to 0.100.0 or later. Older releases reject the config that `authorizationProvider` fills with "Invalid key" on `functions.idsReaching` or `versions.bump`. CI now validates that config against better-supabase's own config schema at the floor and at the pin.

BREAKING: `definePermDock(...).fromClaims(claims)` from `permdock/better-supabase` decodes claims as `permdock/supabase` does, through `subjectFromSupabase` and the `subject` option. It reads the hook's compact `memberships` claim and `memberships_truncated`, and accepts `null` for an anonymous caller. The `claims` option is gone from this entry; set `subject` instead.

The grants command that better-supabase doctor prints for a PermDock hook is now `permdock generate && supabase db schema declarative sync -f permdock_hook` under pg-delta, which writes the hook from `rls({ split: ["hook"] })` as well as from `supabaseHook()`. The better-supabase setup page now runs as written on a fresh project.
