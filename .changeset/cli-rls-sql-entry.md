---
"permdock": minor
---

New entry `permdock/cli/rls-sql` exports `generateRlsSql` and its types without the command runner, so a server route can import it statically and a bundler includes it; `permdock/cli` keeps re-exporting both.
