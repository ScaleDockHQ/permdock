---
"permdock": minor
---

`permdock/cli` exports `generateRlsSql(policy, options)`, which returns the SQL `permdock generate --only rls --target sql` writes, built in memory without reading a file, a database or the network: the whole script, the table policies, helpers and seeds apart, the grant keys and the warnings, or the refusal the CLI exits 2 with. The docs site uses it for the new playground at `/docs/playground`, where a definition typed in the browser shows its RLS policies, helper SQL, grant keys and each persona's in-process access.
