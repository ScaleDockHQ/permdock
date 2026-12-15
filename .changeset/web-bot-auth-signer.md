---
"permdock": minor
---

`webBotAuthSigner` in `permdock/server` signs outbound requests as a Web Bot Auth agent, for webhook deliveries, PermDock Cloud calls and agents of your own. Its `fetch` goes wherever an option takes a `fetch`, and `jwks` is the public key set to serve. It does not follow redirects, so a signature never reaches another server.
