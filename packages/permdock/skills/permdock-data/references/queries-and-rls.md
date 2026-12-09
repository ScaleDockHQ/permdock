# Queries and generated RLS

Owning pages: [protected queries](https://permdock.com/docs/concepts/policies#protected-queries), [RLS adapter](https://permdock.com/docs/adapters/rls), [`permdock rls`](https://permdock.com/docs/cli/rls), and the ORM pages [Drizzle](https://permdock.com/docs/adapters/drizzle), [Prisma](https://permdock.com/docs/adapters/prisma), [Kysely](https://permdock.com/docs/adapters/kysely), [Convex](https://permdock.com/docs/adapters/convex).

## List queries

```ts
import { toWhere } from "permdock/drizzle"; // or permdock/prisma, permdock/kysely

export async function listPosts(permdock: PermDock) {
  const read = permissions.post.read;
  const rows = await db
    .select()
    .from(posts)
    .where(toWhere(permdock.where(read), posts));
  return permdock.filter(read, rows).map((row) => permdock.pick(read, row));
}
```

- `permdock.where(permission)` narrows the query before it runs. It leaves out closure grants and marks the result `partial`; `filter` then drops what a closure refuses, and `pick` redacts fields.
- Under RLS, a `status = $1` filter on an enum column never uses the status column of a composite `(<tenant column>, status, ...)` index. Postgres does not mark `enum_eq` leakproof (`pg_proc.proleakproof`), so it runs the comparison after the policy filter and reads every row of the tenant through the index prefix. This is Postgres behaviour, not a PermDock defect, and it affects every status-lane board that runs as the signed-in user. Only a `security definer` function with an explicit permission check reads the status column of the index. better-supabase doctor BS642 reports an index that leads with an enum column.
- When nothing is granted, `toWhere` returns a constant false expression (no rows). A closure grant cannot compile: `toWhere` throws `PermDockValidationError`.
- `toWhere(condition, table, { columns })` maps schema fields to differently named columns. Graph grants need `{ relations: { closure: 'permdock.permdock_closure' } }`, otherwise a `related` node throws `non-portable-condition`.
- `checkRow` (Drizzle) answers one row as `{ found: false }` or `{ found: true, granted }`, so a handler can tell `404` from `403` with one query.
- Prisma also exports `permdockExtension`. Drizzle, Prisma and Kysely export `withSubject`, which runs a transaction as the subject (`set local role` plus claims) so RLS sees it; its `dialect` must match `rls.dialect`.
- Convex: `createPermDock` from `permdock/convex` returns `withPermDock` and `snapshotQuery`. Identity comes from `ctx` only; function arguments never influence the subject.

## Generate and verify RLS

```ts
// permdock.config.ts: plugins: [rls({ target: 'sql', out: 'migrations/rls.sql' })], rls: { dialect: 'supabase' }
// or rls({ target: 'drizzle' }) for Drizzle pgPolicy exports
```

```bash
pnpm exec permdock generate --only rls
pnpm exec permdock rls import --sql migrations/rls.sql --out src/permissions.generated.ts
pnpm exec permdock rls verify --fixtures rls.fixtures.json
printf %s "$DATABASE_URL" | pnpm exec permdock rls verify --db-url-stdin --fixtures rls.fixtures.json
pnpm exec permdock rls verify --introspect
```

- List the scope instances a permission reaches in process with `permdock.permittedIds(permission, scope, { within })`, never a loop of `can` over memberships with a made-up row.
- Generated policies call `permdock_has('<key>')` and one `permitted_<scope>_ids('<key>')` per declared scope, which Postgres runs once per statement. Hand-written policies that only need membership (an organization switcher) call `member_<scope>_ids()` instead of inventing a permission key. A policy that passes a user id, such as better-supabase's team sharing, calls `member_team_ids_of(<user>)` on Supabase: it answers only when the id is the caller's. Trusted SQL that acts for a stored user (a job, a trigger, a deferred approval) calls `permdock_has_for(p_user, '<key>')` and `permitted_<scope>_ids_for(p_user, '<key>')` in `database` mode, or the generated `permitted_<resource>_rows_for` (`permitted_<resource>_rows_for(p_user, '<key>', <text[] of ids>)` for a known set of rows, such as a share link checked against its creator's access), never a hand-written function that rewrites `request.jwt.claims`. With `rls.rowHelpers`, a hand-written policy or function that needs the rows a permission reaches through the graph calls `permitted_<resource>_rows('<permission key>')` instead of restating closure walks, link hops and `includes`. A table's own `select` or `insert` policy calls the row-valued `can_<resource>(<table>, '<permission key>')` instead, so `insert ... returning` sees the new row. A function that checks a known set of rows (one tenant's, a page, a batch) calls `permitted_<resource>_rows('<permission key>', <text[] of ids>)`, which reads only those ids, instead of the one-argument form, which reads the whole table, or a `can_<resource>` call per row. Hand-written policies and functions that apply no row condition call `permitted_<scope>_ids_by_permission('<permission key>')` or `permdock_has_permission('<permission key>')` instead of spelling a positional `#n` grant key. A screen or RPC that checks many permissions on one organization calls `permitted_<scope>_permission_keys(<id>)` once (or `(<id>, array['<key>', ...])` for a few keys) instead of one helper call per key. A role editor or admin screen lists a role's keys with `permdock_role_permissions(p_role, p_scope, p_tenant, p_scope_id)` (declared roles, and custom roles of the caller's tenant in `database` mode) and the catalog with `permdock_permission_keys()` (`permdock_permission_keys('<scope>')` for the keys a role on that scope can hold), instead of joining `role_permissions` and the custom-role tables by hand; server code reads any tenant's roles with `permdock_trusted_role_permissions`, granted through `rls.trustedReaders`. Set `rls({ tenantType })` (or `rls.scopeTypes`, keyed by scope name or `tenant` and `team`) to the scope columns' types.
- `rls.authorize: 'database'` (default) reads the membership tables per statement; map each under `rls.memberships.scopes.<scope>` with `columns` for its id and its ancestors', and `via` so roles with `for` apply: a column name, or `{ value: 'staff' }` when every row has that kind (never add a generated column for it). `rls.authorize: 'jwt'` reads token claims and stays stale until the token refreshes; keep the token lifetime at 3600 seconds or less (PD019).
- When the role column holds values that are not role keys, give the membership source `role: { column, map: { value: 'role' } }`; a value mapped to `null` grants nothing. `permdock rls explain` prints the tables, membership sources, custom roles table and triggers a generate run binds to, without writing a file. `rls.seeds: 'function'` writes the `role_permissions` rows as `<schema>.seed()` instead of inserts; run `select <schema>.seed();` after each deploy, and PD054 checks the function body.
- `rls.staticGrants: 'ref'` keeps the role grant rows out of the generated SQL. The helpers pin the hash of the bundle `permdock policy bundle` writes, and deny every static grant until `permdock policy bundle --kind sql` has loaded that bundle. Apply the load with the helpers, and run it again after each grant change.
- `rls verify --introspect` checks each `security definer` helper by its full signature, so every overload is checked on its own. A helper finding id names the signature (`helper-definer:permdock.permdock_has(text):helper`); write `rls.verify.ignore` entries with it.
- `permdock rls verify --kind pgtap` writes `supabase/tests/permdock_rls.test.sql` (or `--out`) and, in `database` mode, inserts each fixture's memberships before it switches role.
- The helpers narrow to the tenant claim (`rls.tenantClaim`) whenever the token carries one; the Supabase hook writes it from `activeFrom`. When the app takes the tenant from the URL and one session spans tenants, set `rls.tenants: 'all'` so the database admits every member tenant, and keep filtering each query by the URL's tenant.
- `rls.policyPerRole: true` keeps one policy per role for review. `rls.customRoles: true` resolves tenant-defined roles inside the `permdock_ceiling` view. In `database` mode, save a custom role with `permdock_replace_custom_role_grants(tenant, scope, scope_id, role, allow, deny, include)` and rename or delete it with `permdock_rename_custom_role_grants` and `permdock_delete_custom_role_grants`, never with hand-written `security definer` functions or direct writes; failures raise `22023` or `42501` with the reason as the `hint`. A platform custom role passes a null tenant and scope `global`; a shared custom role passes a null tenant and scope id at its scope. Seeds, jobs and backends with no member caller use the `permdock_trusted_*` variants, which keep the definition checks; grant `execute` on them to a backend role in a migration of your own, never to `authenticated`. Set `rls.customRoleWrites.requires` to the permission your role editor asserts (or `'manageRoles'`) so the database refuses members who may not manage roles (`manage-roles`).
- `rls.force: true` only when the app connects as the table owner. Create views over RLS tables `with (security_invoker = true)` (PD022).
- When read grants set `fields` and clients read tables directly, set `rls.fields: 'views'` and `rls.revokeColumns: true`: clients read `<table>_visible`, whose restricted columns are null unless a grant covers them. PD030 names columns still readable. When a `security definer` RPC or other owner-rights SQL returns those rows, use `rls.fields: 'mask'` and select through `cross join lateral permdock.<table>_mask(t) m`, never a hand-written `case` per column.
- `rls.suspension` drops suspended users' roles and memberships of suspended scope instances, live in both modes. `scopes.<scope>.keep: [permissions.org.restore]` lets members of a suspended instance still hold those permissions (restore, cancel deletion, export) in the helpers, `authorize()`, the token hook and in process, where the membership carries `keep`; `doctor` PD061 lists them.
- When support or impersonation tokens (an `act` claim) reach the Data API, set `rls.readOnlyActors: true`: each table and write command the policies grant gets a restrictive `{table}_{op}_read_only_actors` policy that refuses the write unless `act.read_only` is `false`. Never hand-write that policy per table. With `rls.helpersOnly: true`, every hand-written insert, update and delete policy calls `(select permdock.permdock_actor_may_write())`, and `rls verify --introspect` names the ones that do not.
- To list who holds a permission in one organization (notification fan-out, an approver list), server SQL calls `permitted_<scope>_users('<permission key>', <id>)` in `database` mode, never a hand-written join of memberships and `role_permissions`. No client role may execute it; grant it to the backend's Postgres role.
- When a backend queries Postgres for a verified API key, set `rls.apiKeys` and put the key in the `api_key` claim (`scopes` as permission keys, `tenant` and `roles` for a key that belongs to a tenant): the helpers cap every allow at the scopes and treat a tenant key without `sub` as a service principal of that tenant. A user key whose claim names a `tenant` is held to that tenant even with `rls.tenants: 'all'`, and `permdock_has` is false for it. Never write a `has_scope` check per policy.
- When OAuth clients, MCP clients or agents (a `client_id` or an agent `act` claim) reach the Data API, set `rls.tokenScopes: true`: the helpers and helper-free allows then pass a grant only when the token's `scope` claim reaches its permission, through the same map better-supabase's `delegation.scopes` reads. A Supabase OAuth token carries identity scopes only, so when a policy delegation to `actor('oauth-client')` from `authenticated()` is what grants such a client, set `rls.tokenScopes: { delegations: true }`: the helpers then also pass the delegation's keys for a `client_id` token. Other delegations do not compile into SQL. Without `rls.tokenScopes` (or `rls.apiKeys` for an API key claim), `permdock_has` refuses every global grant to that token, so a delegated client never holds platform permissions at the Data API. Never hand-write a scope check per policy.
- On Supabase every generated helper and policy reads the subject through `permdock_user_id()`: the `sub` in `request.jwt.claims`, and null for the empty `sub` of a tenant service key. It ignores the legacy `request.jwt.claim.sub` setting; SQL that impersonates a user sets `request.jwt.claims`. A hand-written policy such a token reaches calls `(select permdock.permdock_user_id())`, never `auth.uid()`, which fails the uuid cast.
- `rls.assignments` puts a `permdock_assignment` trigger on each mapped membership table, the global-roles table `rls.roles` and each table in `tables`; `ownRole: 'refuse'` (or a map of tables) also refuses a client write to the caller's own row. `doctor` PD064 names a guarded table no migration puts the trigger on.
- SQL that assigns roles calls `permdock_can_assign_any(role, tenant, scope, scope_id)`, which covers declared and custom roles; SQL acting later for a stored user (an invitation accept re-checking the inviter) calls `permdock_can_assign_any_for(user, ...)`. `permdock supabase inspect` lists both in the manifest's `rls.helpers`.
- Index suggestions (the `indexes` part of `rls.split`, or `index suggestion` warnings) cover only the columns the policies and helpers look rows up by. Pipe the URL to `generate --db-url-stdin` so it leaves out indexes an existing index already leads with and columns the table lacks; never hand-copy a suggestion that duplicates an existing composite index.
- Never emit `service_role`. Fixtures may carry `memberships`, `tenant` and `customRoles`.

## Logged reads

A resource with `audit: { reads: 'logged', purposes: ['treatment', 'billing'] }` gets no `select` policy, and `select` is revoked from `anon` and `authenticated`. Read it with:

```ts
const { data } = await supabase.rpc("permdock_read_care_plan", {
  p_permission: "care_plan.read",
  p_ids: [id], // or null for every permitted row
  p_purpose: "treatment",
});
```

The function refuses a missing, undeclared or unlisted purpose with `42501` and hint `purpose`, writes one `permdock_read_audit` row per returned record, and takes a break-glass claim's purpose when one is valid. `rls.readAudit: { review, retain }` sets who reads the audit and when `permdock_read_audit_prune()` drops rows. In process, granted decisions on rows carry `audit: 'read'` on the decision event. RLS fixtures take a `purpose` for `rls verify`.

## SQL as the authority

When the database already holds the rules, skip `generate`. Map each helper in `rls.functions`, write `sqlFunction` twins in the policy, and fail CI on `rls verify --db-url-stdin`. `rls.inlineFunctions: true` inlines the twin for targets that cannot call a SQL function.

A set-returning helper that returns the ids the subject may read uses `set: { column: 'id' }`; `generate` calls it once per statement as `"id" in (select <helper>(<args without row fields>))`, so pass only the helper's own arguments. Keep the helper `stable` or `immutable` so Postgres plans it as a hashed SubPlan (or an InitPlan). `rls import` reads `col in (select fn(...))` and `col = any (select fn(...))` with no `FROM` or `WHERE` back as the same set form; PD086 checks that the column is declared and warns when row-field args would be dropped.

When hand-written policies call the app's own helpers (`org_ids_with_permission`, `has_org_permission`), map each under `rls.migrate.helpers` with its `form` (`ids`, `row`, `scoped`, `global`, `membership`) and the legacy keys under `rls.migrate.keys` or `prefixes`. Run `permdock rls migrate --dry-run`, read the skipped calls, and apply by running it without `--dry-run`. Generate with `rls.helpersOnly: true` while the policies stay hand-written. A `row-conditions` skip means that table's policy should be generated, not migrated.

Write new hand-written policies with `permdock/rls`, not as SQL strings: `rlsPolicies<Database>({ scope })` checks tables, columns and values against the generated types, escapes every identifier and literal, and writes `col = any(array(select permdock.permitted_<scope>_ids('<key>')))` and `(select auth.uid())`. Reach for a preset first (`ownerOnly`, `tenantMember`, `tenantRole`, `publicReadTenantWrite`, `softDeleteTenant`, `storageTenantFolder`). Declare the actors in `rls.verify.personas` and state outcomes per fixture under `personas`, so `rls verify` prints the access matrix and checks each cell against the database.

When the old helpers read a permissions table that triggers keep in step (`user_permissions`), list it under `rls.migrate.tables`. `permdock rls migrate` then reports its refresh triggers and every policy, view or function that still reads it, and `permdock doctor` reports PD066 while the migrations still create it. Rewrite each reader, then run `permdock rls migrate --retire-out <migrations dir>/`, which exits `1` and writes nothing while a reader remains. Never hand-write the drop with `cascade` ([retire a materialised table](https://permdock.com/docs/cli/rls#retire-a-materialised-table)).

Triggers the app owns on generated tables (an audit trigger, a notification) go in `rls.triggers` or `rls.audit`, so they live in the generated files; never in a migration that patches the generated tables afterwards ([triggers and audit](https://permdock.com/docs/cli/rls#triggers-and-audit)).

## Attributes RLS cannot see

A grant condition on `context.*` cannot be enforced by the database (PD027). Compare with a server-set `principal.claims.*` claim instead, never one from `user_metadata`. On Supabase, `supabase.hook.attrs` lists only server-owned columns or `app_metadata.<key>` entries clients cannot update (PD028). A check that must refuse a sign-in (single sign-on enforcement, a locked account) goes in `supabase.hook.before` as a schema-qualified `(event jsonb) returns jsonb` function the generated hook calls first; never a second hook or a hand edit of the generated one. Declarative schemas (`rls.split`) default to pg-delta (Declarative Schemas 2.0); `supabase.schemas: 'migra'` or `'migrations'` opts out ([schema workflow](https://permdock.com/docs/cli/rls#schema-workflow)). The hook, declarative schemas and `tableMembershipSource` / `junctionMembershipSource` membership sources are on the [Supabase adapter](https://permdock.com/docs/adapters/supabase) and [Supabase hook](https://permdock.com/docs/adapters/supabase-hook) pages.
