---
"permdock": patch
---

`permdock/jwt` reads a token header as UTF-8. A valid token whose `kid` has characters outside ASCII was refused with `unknown-kid`, also when the key set had that key.
