---
"permdock": patch
---

`blockApprovalStore` reports why the approvals block refused a decision. An agent's, an ineligible approver's, a late or a closed decision is an `ApprovalError` with its code, so `approvalsHandler` answers 403, 401 or 409 and not 500.

`list` pages by position instead of by offset: a request filed or decided between two pages no longer shifts the next one. Requests filed at the same instant are no longer skipped between two pages of the block. A `next` cursor from before the upgrade reads as an empty last page; start the list again.
