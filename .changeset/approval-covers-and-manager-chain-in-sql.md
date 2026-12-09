---
"permdock": minor
---

SQL approvals now honour a cover limited to `permissions`, and the manager walks share one chain and one bound with the app.

- `rls.approvals.deciders.<name>.permission` takes a permission reference such as `permissions.expense.approve`. A cover that lists its key counts for that decider, so a cover limited to `expense.approve` lets its delegate decide expenses and not leave requests, as `approvalsHandler` does. A decider without `permission` counts only covers that list none, as before. With `delegations`, the new `permdock_is_approver_by_permission(p_approvers, p_tenant, p_requester, p_resource, p_permission)` takes the permission too; the four-argument `permdock_is_approver` is unchanged in what it admits. `permdock_request_approver_ids_by_permission` is written when a decider sets `permission`.
- `rls.approvals.managers` accepts `{ chain: { table, id, reportsTo, user, tenant, active, depth } }`. The user helpers (`permdock_manages`, `permdock_request_approver_ids`, `permdock_managed_user_ids`), the four row helpers and every decider then walk the same rows, and a row without a user account or an inactive manager row passes the walk on. A decider's own `chain` keeps working and is reported by `permdock doctor` as PD160.
- `MAX_MANAGER_LEVELS` is 32, so `manager({ levels })` takes up to 32 and `permdock_manages` accepts the same range; both were 8. Walks that name no depth stay at 8. A decider takes `depth` when `managers.chain` is set.
- A requester who holds a cover from their own manager can no longer approve their own request through `permdock_is_approver` or `permdock_approver_request_ids`. The deciders and `permdock_request_approver_ids` already refused them. `testApprovalStore` gains the same vector.

Rerun `permdock generate`: the generated `permdock_is_approver` now calls `permdock_is_approver_by_permission`, and `permdock_manages_for` accepts levels up to 32.
