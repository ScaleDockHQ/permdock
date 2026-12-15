# 0117. Federation trust adds to the address rules of a remote PDP

- Status: accepted
- Date: 2026-12-15

## Context

OpenID Federation 1.1 is Final and lets an operator vouch for a PDP it does not run. `remotePdp` already refuses metadata for another PDP and endpoints on an origin the app did not name. No specification registers an Entity Type Identifier for an AuthZEN PDP, and AuthZEN responses are not signed.

## Decision

`federationTrust` in `packages/permdock/src/pdp/federation.ts` resolves the trust chain itself, over the JWT verifier of `permdock/jwt`. Its result replaces only the well-known AuthZEN document: the checks on `policy_decision_point` and on endpoint origins stay. `entityType` is required. All seven standard metadata policy operators are implemented, because skipping one would accept metadata a superior forbids. Anything unknown that is marked critical makes the chain invalid.

## Consequences

`permdock/pdp` needs the optional peer `jose` when `federationTrust` is used. A chain is kept for a day at most, since the protocol has no revocation. Trust marks and registration are left out until a PDP federation needs them.

## Alternatives considered

- **Ask a resolve endpoint.** It is less code, but it trusts whoever runs the resolver with the whole decision.
- **Accept any origin the chain names.** Evaluations carry memberships, and a federation member should not choose where they go.
- **Default `entityType` to `authzen_pdp`.** A name we made up would look like a registered one.
