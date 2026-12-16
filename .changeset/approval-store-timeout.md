---
"permdock": minor
---

`resumeDecision` and `storedApprovalToken` no longer wait forever on an approval store that never answers. They wait at most a `timeout` in milliseconds (the call's `timeout`, else the store's new optional `ApprovalStore.timeout`, else `DEFAULT_APPROVAL_TIMEOUT`, 5000), then a resume is `denied` with the new denial reason `approval-unavailable` and `storedApprovalToken` answers `undefined`. Denial reasons are public API: code that switches over `DenialReason` exhaustively must handle `approval-unavailable`. A store that throws or rejects still makes the resume reject.
