---
"permdock": minor
---

`permdock/approvals` adds `resolveCibaApproval`, which approves a pending request with the ID token of a CIBA Core 1.0 authentication, and `cibaAuthenticationRequest`, which builds the request parameters that come from the approval. The ID token is refused when it was issued before the request or, in push mode, when it does not bind `auth_req_id` and the delivered tokens. The person it names goes through the same eligibility checks as in `approvalsHandler`. `replay` takes a `ReplayStore`, so one ID token approves one request; set it in poll and ping mode.
