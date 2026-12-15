---
"permdock": minor
---

`webBotAuthVerifier` and `discoverViaSignatureAgent` follow `draft-ietf-webbotauth-httpsig-protocol-01`, so requests from current signers verify and the actor is the agent, not its key.

- A signature may cover `"signature-agent";key="sig1"`, which every current signer sends, and the other component parameters of RFC 9421: `;sf`, `;bs` and `@query-param;name`. `@target-uri` counts as well as `@authority`, and an absent query is `?`.
- The signature is picked by `tag="web-bot-auth"` from every `Signature-Input` member, and uses only the `Signature-Agent` member it covers.
- Directories are cached for their `max-age`, at most 100 of them, so a removed key stops verifying.
- **Breaking:** `actor.id` is the URL the key was read from, and the key id moves to `actor.keyid`. `limit: { by: 'bot' }` counts per URL, so its counters start again once.
- **Breaking:** a directory must answer 200 without a redirect, and `keyid` must be the key's RFC 7638 thumbprint. The `kid` in the directory is ignored.
- **Breaking:** a `Signature-Agent` value with a path is fetched as it is sent, and a bare origin means its well-known directory. A member with parameters is ignored.
- **Breaking:** a malformed structured field is refused as a whole, such as a doubled `;` in `Signature-Input`.

| Old                                                       | New                                                                    |
| --------------------------------------------------------- | ---------------------------------------------------------------------- |
| `actor.id` (the key id)                                   | `actor.keyid`                                                          |
| `actor.id` in a policy, limit store or audit query        | `https://<agent origin>/.well-known/http-message-signatures-directory` |
| A `keys` lookup that returns the JWK it read from `agent` | Return `{ key, agent }`; a bare JWK leaves `actor.id` the key id       |
