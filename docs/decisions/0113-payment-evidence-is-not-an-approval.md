# 0113. A payment mandate is evidence on an approval request, and never the approval

- Status: accepted
- Date: 2026-12-15

## Context

AP2 v0.2, the Agentic Commerce Protocol (2026-04-17) and x402 v2 each let a payer sign what an agent may pay. An approver and an auditor want to see it next to the request. The obvious shortcut is to treat a valid mandate as permission to pay.

## Decision

- `ApprovalRequest.evidence` is an optional list of `PaymentEvidence` on the v1 wire format. No decision, eligibility check or store reads it.
- `paymentEvidence(payment, terms)` compares an authority the app already verified with the app's own order, and answers with a typed reason when they differ.
- The evidence holds the terms and a digest. It never holds the mandate, the token or the payload, because an x402 payload and an ACP token can be spent by whoever reads the approval.
- The `accepted` part of an x402 payload is unsigned. On `eip155` it must equal the signed EIP-3009 or Permit2 authorization, which also gives the expiry. Where the signed part is opaque, the evidence says `unsignedTerms`.
- PermDock verifies no signature here. AP2 has its own chain of open and closed mandates, ACP tokens live at the payment provider, and x402 payloads are checked by a facilitator. Authentication stays upstream.

## Consequences

- A payment still needs its own grant and its approval. A signed mandate for the right amount does not skip either.
- AP2 is pre-1.0. A new `vct` is refused as `unsupported` until the reader supports it.
- PermDock Cloud stores the field as it stores any other additive v1 field.

## Alternatives considered

- **Put the evidence in `x`.** `x` is the application's own data, so no consumer could rely on its shape.
- **A grant that a mandate satisfies.** The agent collects the mandate, so the agent would supply its own permission.
