---
"permdock": patch
---

`permdock.manifest.json` is now written the way oxfmt and Prettier format a JSON file: each array that fits in 80 columns stays on one line. A formatter run over the project no longer changes the file, so it no longer needs an ignore entry. The next `permdock generate` rewrites an existing manifest once with the same content in the new layout, and `generate --check` reports that rewrite until it runs.
