---
"permdock": patch
---

`permdock_approver_request_ids` reads an optional `permission` on each request and counts a cover limited to permissions when it lists that key, as `permdock_is_approver_by_permission` does, and `permdock_approver_for_ids` gains a `(p_tenant, p_resource, p_permission)` form. Calls without a permission behave as before. Rerun `permdock generate`.
