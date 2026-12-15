# 0114. An OCSF attestation is signed with ECDSA P-256 and each chain has one writer

- Status: accepted
- Date: 2026-12-15

## Context

OCSF 1.9 added the `record_integrity` profile, and 1.10 added `digital_signature.value`, the first place the signature bytes can go. The schema says a signature is computed over the event's fingerprint and that a verifier rebuilds the signing input from `serialization_id`. For Ed25519 the two readings give different signatures: over the digest, or over the canonical event.

## Decision

- `OCSF_VERSION` is 1.10.0.
- `ocsfAttestor` accepts a P-256 key only. ECDSA with SHA-256 over the RFC 8785 form signs exactly the SHA-256 fingerprint, so both readings agree.
- A chain has one writer, and the app stores its head. PermDock keeps no chain state outside the attestor the app made.
- `verifyOcsfChain` reports the first failing event and the head. It cannot see events cut from the end, and says so.

## Consequences

- An app with an Ed25519 key needs a second key for attestations.
- Parallel instances write parallel chains.
- `signDecisionBatch` stays: it signs an export in PermDock's own format, with any key `joseTokenSigner` takes.

## Alternatives considered

- **Ed25519 over the digest bytes.** No other reader is known to agree on it.
- **A shared chain with a lock in a store.** Every decision would wait for it.
