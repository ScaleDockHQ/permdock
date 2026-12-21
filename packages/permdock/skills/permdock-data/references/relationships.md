# Relationship graph

Owning page: [relationships](https://permdock.com/docs/concepts/relationships). Named scopes are tenancy (fixed levels); the graph is the objects under them, with no fixed depth.

## Declare

```ts
export const permissions = definePermissions({
  doc: resource(Doc, {
    actions: ["read", "update"],
    parent: { field: "folderId", resource: "folder" },
    relations: { owner: "ownerId" },
  }),
  folder: resource(Folder, {
    actions: ["read", "share"],
    parent: { field: "parentId", resource: "folder" },
    relations: {
      editor: { edge: "folder_editors" },
      viewer: { edge: "folder_viewers", expiresAt: "expires_at" },
    },
    restricted: "restricted",
  }),
});
```

| Relation   | Declared as                                                           | Held when                                                                                                                   |
| ---------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Field      | `owner: 'ownerId'`                                                    | the row's field is the principal's id                                                                                       |
| Edge table | `{ edge, object?, subject?, startsAt?, expiresAt?, match?, groups? }` | a row of `edge` links the object and the principal, has started and has not expired                                         |
| Principal  | `{ principal, period? }`                                              | the row's column is the principal's id, inside `period` (a manager, an account delegate)                                    |
| Array      | `{ array, group?: { resource, relation } }`                           | the row's array column contains the principal's id, or an id of `group.resource` where the principal holds `group.relation` |
| Implied    | `{ includes: ['editor'] }`                                            | the principal holds a listed relation                                                                                       |

For parent rows that store audience lists as array columns (`user_ids`, `team_ids`), declare separate array relations (`{ array: 'user_ids' }` and `{ array: 'team_ids', group: { resource: 'team', relation: 'member' } }`) and combine them with `includes`; keep `parent` and `links` scalar. Custom `RelationSource.related` implementations return `{ principal: { id } }` or `{ group: { resource, id, relation } }` per element.

`groups` lets an edge row name a team, another graph resource or a named scope: `{ column: 'kind', resources: { team: 'member' } }` when one column names the kind, `{ resources: { team: { relation: 'member', subject: 'team_id' } } }` when the share table keeps each subject kind in its own typed column, or `{ scope: 'agency', subject: 'agency_id' }` with `subject: false` when the edge holds a named scope instance and no direct user column (in process, `RelationSource` returns `{ scope, id }` in `RelationHolder`; in RLS, it compiles against `member_<scope>_ids()`).

For period-bounded relations (`{ principal, period: { startsAt, expiresAt } }`), use `testPeriodIsolation` from `permdock/testing` to assert that two holders read only their own period's rows and neither reads the other's or `outside` rows.

A resource that parents itself makes a chain. `restricted` names a boolean column: a restricted row is reached only by grants on itself, never through its ancestors or its links. `restricted: { field, stops: ['parent'] }` closes only the paths it lists (`'parent'` and link names), for example a folder hidden from shares above it but still readable by everyone with drive access; a closed link also stays closed for the rows below a restricted row, within 32 levels. `links` names to-one references a grant can cross with `through: ['folder', 'team']`.

## Grant

```ts
grants: [
  allow(permissions.doc.read, { to: relation(permissions.doc, 'owner') }),
  allow(permissions.doc.read, {
    to: relation(permissions.folder, 'viewer', { through: 'parent', depth: 16 }),
  }),
],
```

Add `requires: permissions.file.read` to a graph grant to count a share only where the user also holds that permission through a role in the row's organization; a list (`requires: [permissions.file.read, permissions.file.download]`) requires each. `to: inherit(permissions.drive.read, { through: ['drive'] })` grants on a row wherever the subject may read the drive its `drive` link points to, by any grant of `drive.read`; the source needs `row`, and the RLS generator writes the target's `permitted_<resource>_rows`. `depth` defaults to 16 and is at most 32. `relation(permissions.asset, 'owner', { through: ['asset'], at: 'createdAt' })` counts an owner only when the edge's `startsAt` / `expiresAt` window (or a principal `period`) covered the row's `createdAt`, for history such as work orders opened during one ownership; it is allow-only and server-only, and RLS calls `permitted_<resource>_ids_at(relation, at)`. An array in `to:` is an intersection, so "owner or viewer" is two `allow` grants. Prefer `relation()` over `where: { authorId: principal.id }` when the resource declares the relation.

## Load

Pass `relations: memoryRelationSource(permissions, { rows, edges })` in tests, or a `RelationSource` (`ancestors`, `related`) over the app's tables, to `createPermDock`. Evaluation stays synchronous; with an async source, call `await permdock.prefetchRelations(permission, rows)` before `can` or `filter`. Without a source, or with one that threw, graph checks deny with `relation-unavailable`; a chain past `depth` denies with `relation-depth`. Answers are cached per instance, never at module level.

## Share dialogs

`const { holders, complete } = await whoCan(permdock, permission, row)` lists who holds a permission on one object and how. Show `complete: false` honestly: some holders could not be listed. `whoCan` never grants.

## In Postgres

`permdock generate --only rls` emits the `permdock_closure` table, its statement triggers and `permitted_<resource>_ids(relation)` helpers. Snapshots carry no graph: graph grants are `portable: false` on the client and go to the decision endpoint. Check with:

```bash
pnpm exec permdock rls verify --tree
pnpm exec permdock doctor --only graph
```

`--tree` seeds a generated object graph in a rolled-back transaction and compares it with `can()` per principal. PD031 flags a self-parent no `through: 'parent'` grant walks, or a `restricted` column no graph grant reaches; PD032 flags a graph resource RLS cannot name.
