---
"permdock": minor
---

`permdock/better-supabase` adds `blockToolApproval`, which reads a tenant's tool policies from the ai-chat block for `composeToolApproval`, and `blockRunSource`, which reads the workflows block's runs. `permdock/workflow` takes a `runs` option, so a run ticket stops acting once its run is cancelled or ends. The catalog moves to better-supabase 0.108.0; the peer floor stays 0.107.0.
