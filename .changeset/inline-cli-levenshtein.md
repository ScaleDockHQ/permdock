---
"permdock": patch
---

`permdock/cli` replaces its bundled `fastest-levenshtein` dependency with an inline edit-distance helper for did-you-mean suggestions, leaving the CLI startup path with no third-party package imports.
