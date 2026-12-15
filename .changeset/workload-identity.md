---
"permdock": minor
---

`permdock/jwt` reads workload credentials. `subjectFromJwtSvid` verifies a SPIFFE JWT-SVID and `subjectFromWimse` a WIMSE Workload Identity Token with its Workload Proof Token or HTTP message signature. Both check the token against the keys of its own trust domain (`workloadTrust`) and return a `workload` principal. `on('auth')` has a new cause, `workload-proof-invalid`.
