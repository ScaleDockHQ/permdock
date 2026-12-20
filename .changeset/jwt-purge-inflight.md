---
"permdock": patch
---

`createKeyCache.purge` drops a JWKS or discovery fetch still in flight, so the purged keys are not written back when that fetch finishes.
