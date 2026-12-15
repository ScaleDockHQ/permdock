---
"permdock": minor
---

`permdock/jwt` can check what a wallet presents. `verifyPresentation(vpToken, { nonce, audience, credentials })` verifies the SD-JWT VC credentials of an OpenID4VP 1.0 response: the issuer's signature, the disclosed claims, the holder's Key Binding JWT and the Token Status List. It returns the claims in the shape of `principal.assurance.verified`, so a policy can use them. `credentialTrust` names the issuers you accept, by JWKS or through your own `x5c` validation as HAIP 1.0 requires.
