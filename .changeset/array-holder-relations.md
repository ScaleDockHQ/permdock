---
"permdock": minor
---

Add opt-in array-backed holder relations (`ArrayRelation` and `ArrayRelationGroup`) to `resource()` relations (`{ array: 'user_ids' }` and `{ array: 'team_ids', group: { resource: 'team', relation: 'member' } }`, combinable with `includes`), supported across in-process `RelationSource` evaluation, `where()`, Drizzle, Kysely, Prisma (`resolveRelated`) and PostgreSQL RLS (`permitted_<resource>_ids`). Order generated `permitted_<resource>_rows` helpers topologically across multi-hop `inherit()` chains so parent row helpers are emitted before child row helpers that call them.
