---
"permdock": patch
---

The comment at the top of the generated custom access token hook shows the config block in the format of the project's Supabase config file. A project on `supabase/config.jsonc` or `config.json` gets a JSON block under that file name instead of a TOML block under `config.toml`. Run `permdock generate` to update the hook file; `permdock generate --check` reports the old header as drift.
