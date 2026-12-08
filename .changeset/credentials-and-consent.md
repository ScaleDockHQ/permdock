---
"permdock": minor
---

Three additions for key forms, consent screens and connected-client lists.

- **`credentialPermissions(permdock, pick, { tenant?, kind? })`.** Turns a picker choice (`{ preset: 'read' | 'write' }`, `{ role }`, `{ pattern: 'invoice.*' }`, `{ permissions }`, or a list of them) into `{ permissions, refused }`: the permissions the subject may put on an API key, and the others with `cause` `interactive-only`, `global` or `not-held`.
- **`describeConsent(permdock, delegation, { operations? })`.** Lists what a delegation covers as readable entries grouped by resource, from permission and operation meta, plus `unknown`: the scopes and types that reach no permission.
- **`ConnectedClientSource`.** Lists and revokes the clients a principal authorised (`clientsFor`, `revoke`) and publishes each revocation to the `RevocationFeed`. `memoryConnectedClientSource` is the in-process default and `testConnectedClientSource` in `permdock/testing` is its conformance runner.
