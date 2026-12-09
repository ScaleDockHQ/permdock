---
"permdock": minor
---

Contacts narrow in compiled row-level security, and limits count anonymous and agent callers on their own.

- `rls.contacts: { via: 'contact' }` (`via` defaults to `'contact'`): the generated `permitted_<scope>_ids` helpers, in `jwt` and `database` mode, and the membership check of a resource role drop, for a membership whose `via` is the contact kind, every write key of a role without `for`. A role whose `for` lists `contact` keeps its writes, and a custom role counts for nothing on a contact membership. Doctor `PD165` reports a scoped role with write grants and no `for` in an app with contacts, and an `rls verify` fixture subject takes `kind: 'contact'`, so the database can be compared with `can()`.
- `limit: { by: 'bot' }` counts each verified Web Bot Auth signer (the key id of the `web-bot-auth` actor) on its own, and `limit: { by: 'client' }` each client key the server sets in `context.client` from a verified request fact, such as an IP prefix the server chooses. A call without that fact is `limit-unavailable`. `LimitConsumeInput` gains `botId` and `clientKey`, `testLimitStore` checks the new partitions, and the catalog and pushed-policy schemas accept the two values (an enum widened, no field removed). A custom `LimitStore` that keys only on the existing ids must add `botId` and `clientKey` to its key, or it shares one counter between callers under the new values.
