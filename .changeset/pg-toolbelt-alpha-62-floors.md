---
"permdock": minor
---

`permdock` now requires `@supabase/pg-delta` 1.0.0-alpha.62 and `@supabase/pg-topo` 1.0.0-alpha.9 or newer, which better-supabase 0.98.0 installs. `rls verify --shadow` lists only the diagnostics pg-delta marks as blocking, and stops with the release it needs when it finds an older pg-delta. Doctor PD125 no longer leaves out a duplicate or a cycle between overloads of one function, because pg-topo 1.0.0-alpha.9 tells overloads apart.
