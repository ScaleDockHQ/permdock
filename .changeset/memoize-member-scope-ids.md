---
"permdock": patch
---

With `rls.memo`, the generated `member_<scope>_ids()` keeps its answer for the statement like `permitted_<scope>_ids`, so a function whose policies call it many times reads the memberships once. Regenerate the helpers with `permdock generate --only rls` to get it.
