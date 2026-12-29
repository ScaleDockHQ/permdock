---
"permdock": patch
---

`permdock/better-supabase` is tested against better-supabase 0.129.0. The peer floor stays `>=0.121.0`. `permdock --json` keeps its error format; better-supabase 0.128.0 changed the one its own CLI prints, so a script that reads both CLIs has to handle each.
