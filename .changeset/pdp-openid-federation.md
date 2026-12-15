---
"permdock": minor
---

`permdock/pdp` can trust a remote PDP through OpenID Federation 1.1. `remotePdp({ url, trust: federationTrust({ trustAnchors, entityType }) })` takes the PDP's endpoints from its trust chain, with the constraints and metadata policy of every superior applied. A PDP without a valid chain denies with `pdp-unavailable`, and so does one whose superior states a naming constraint that is not a host name.
