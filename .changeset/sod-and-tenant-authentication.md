---
"permdock": minor
---

`approval: { excludes: [relation(permissions.bill, "preparer")] }` removes the people a row names from the eligible approvers, whoever requested it, in `approvalsHandler`, `resolveApproval` and `permdock_is_approver` (an `excluding` approver); a missing `relations` source or a failed read refuses every approver. `exclusiveWith` is now a deferred constraint trigger on the scope's membership table (`permdock_exclusive_<scope>`, hint `conflicting-role`). `TenantSettings.authentication` (`assurance: { aal, amr, maxAge }`, `sso: { issuers }`) makes every decision in a tenant deny with `insufficient-user-authentication` and a step-up hint when a member signs in more weakly, in `can`, snapshots and RLS (`rls.tenantAuthentication: { table, columns }`). `approval-request-v1`, `catalog-v2` and `pushed-policy-v1` gain an optional `approvers.excludes`; PermDock Cloud and any other reader of the approval request must refuse a request whose `excludes` it cannot evaluate.
