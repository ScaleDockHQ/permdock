---
"permdock": minor
---

An approval request can carry `evidence`: what the payer signed in an AP2 v0.2 payment mandate, an Agentic Commerce Protocol delegated payment token or an x402 v2 payment. `paymentEvidence` from `permdock/approvals` compares it with your own order and keeps the terms with a digest, never the credential. The terms of an x402 payment on an EVM network are compared with the signed authorization; `unsignedTerms` marks the ones that could not be. Evidence approves nothing. `requestApproval` and `resumeDecision` take it as `evidence`, and it is a new optional field of the `approval-request-v1` format.
