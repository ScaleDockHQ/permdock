---
"permdock": minor
---

`permdock/jwt` verifies and signs with the post-quantum ML-DSA algorithms of RFC 9964. List `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` in `algorithms`, or pass one as the `alg` of `joseTokenSigner`. An `AKP` key works only with the `alg` it names, a published key that carries its private seed is refused, and the JWKS a signer publishes never contains `priv` or `oth`. ML-DSA is never a default.
