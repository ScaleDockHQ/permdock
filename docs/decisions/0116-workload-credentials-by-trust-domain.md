# 0116. Workload credentials are verified by trust domain, and a WIT needs its proof

- Status: accepted
- Date: 2026-12-15

## Context

A SPIFFE or WIMSE identifier names its trust domain, and both specifications bind the keys to that domain, not to an issuer URL. `joseTokenVerifier` has one key set. The WIMSE documents are working group drafts, and the repository builds a draft only when a stable twin exists.

## Decision

`workloadTrust` in `packages/permdock/src/jwt/workload-trust.ts` keeps one key set per configured trust domain and chooses by the domain in `sub`. It selects bundle entries by `use`. `subjectFromJwtSvid` covers the stable SPIFFE format. `subjectFromWimse` follows workload-creds-03, wpt-02 and http-signature-09, and refuses a token without a proof. The audience comes from options only.

## Consequences

A change in the drafts is a breaking change of `subjectFromWimse` until they are RFCs. Signature algorithms are the ones `permdock/jwt` already has, so ES384 and the other larger SPIFFE algorithms are refused. `jose` stays an optional peer, and message signatures use the Web Crypto code of `permdock/server`.

## Alternatives considered

- **One JWKS for every domain.** A partner's key could sign for your own workloads.
- **Read a WIT as a bearer token when no proof is sent.** The drafts forbid it.
- **`subjectFromSpiffe`.** SPIFFE has three credential formats with different rules.
- **Issue proofs as well.** No PermDock transport needs one yet.
