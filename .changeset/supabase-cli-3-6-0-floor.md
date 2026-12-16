---
"permdock": minor
---

PermDock supports Supabase CLI 3.6.0 and later; before this release the floor was 3.2.0. This is a breaking change for a project on an older CLI.

- Upgrade the `supabase` dev dependency to 3.6.0 or later. Doctor PD136 warns below it.
- Replace `[experimental] stack = true` in the Supabase project config with `[experimental.stack]` and `enabled = true`. PD136 now warns about the boolean form and prints the table form.
- `--local` neither reads nor sets `SUPABASE_EXPERIMENTAL_STACK`. Set `SUPABASE_EXPERIMENTAL_STACK_ENABLED` instead.
- `permdock rls verify --advisors` runs `supabase issues` only and no longer falls back to `supabase db advisors`.

With better-supabase 0.112.0 or later, `authorizer` from `permdock/better-supabase` gives an in-app agent run only read-only permissions unless the run passes `write: true`, because better-supabase now sends the run's `readOnly`. Pass `write: true` to `createAgentRuntime` for an agent that may write.
