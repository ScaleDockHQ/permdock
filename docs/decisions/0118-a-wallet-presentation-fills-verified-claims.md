# 0118. A wallet presentation fills verified claims

- Status: accepted
- Date: 2026-12-15

## Context

OpenID4VP 1.0 and HAIP 1.0 are Final. `principal.assurance.verified` holds claims an OpenID Provider verified, and a wallet credential states the same kind of fact. A verifier also has to build requests, host a response endpoint and decrypt responses, which is authentication work that stays upstream (invariant 13). HAIP requires issuer keys from an `x5c` chain, and Web Crypto has no certificate path validation.

## Decision

`verifyPresentation` in `packages/permdock/src/jwt/presentation.ts` checks a decrypted `vp_token` with SD-JWT VC credentials and returns `VerifiedClaims[]`. It returns no principal. `credentialTrust` finds issuer keys in exactly one way: a JWKS per `iss`, or a `certificates` function of the app that validates the chain and names the issuer. A Key Binding JWT is always required, and a credential with a `status` must be valid in its Token Status List. Digests use the SHA-256 of the core, signatures go through `jose`, and lists are inflated with `DecompressionStream`.

## Consequences

Nothing new is installed. Apps that follow HAIP write or import the chain validation. SD-JWT VC and the Token Status List are in the RFC Editor queue, so a change there reaches `permdock/jwt`. `mso_mdoc`, transaction data and issuance are left out.

## Alternatives considered

- **Return a principal.** A credential often has no identifier, and a presentation inside a session should not replace who is signed in.
- **Validate certificate chains.** It needs a certificate library as a dependency or ASN.1 code of our own, and both break an invariant.
- **Depend on an SD-JWT library.** The processing is a small set of rules over code the package already has.
