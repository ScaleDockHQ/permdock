---
"permdock": patch
---

`schemas/supabase-claims-v1.json` accepts the tokens PermDock and better-supabase mint for agents and bound support sessions: `act.kind: "agent"` with `tools` and `read_only`, and `session_kind`, `tenant_id` and `grant_ref` on a support level. The descriptions say what an absent claim means.
