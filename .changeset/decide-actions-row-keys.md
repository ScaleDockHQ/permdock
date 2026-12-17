---
"permdock": minor
---

`permdock` adds `decideActions(permdock, leaves, rows, options?)` to decide a resource subtree or list of leaves across many rows in one simulation, reporting `granted`, `approval-required` or `denied` with the primary denial reason. Generated RLS row helpers add `permitted_<resource>_row_keys(p_ids, p_keys)` for `security invoker` callers.
