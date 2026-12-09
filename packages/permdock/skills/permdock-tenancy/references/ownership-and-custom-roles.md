# Ownership and custom roles

Owning pages: [ownership](https://permdock.com/docs/concepts/ownership) and [custom roles](https://permdock.com/docs/concepts/custom-roles).

## Role options

```ts
const staff = { for: ["staff"], meta: { audience: "staff" } } as const;

roles: [
  role(roles.owner, ownerGrants, {
    on: "organization",
    ...staff,
    min: 1,
    assigns: ["owner", "admin", "member", "viewer", "contact"],
  }),
  role(roles.admin, adminGrants, {
    on: "organization",
    ...staff,
    assigns: ["member", "viewer", "contact"],
  }),
  role(roles.contact, contactGrants, {
    on: "customer",
    for: ["contact"],
    meta: { audience: "portal" },
  }),
];
```

| Option          | Meaning                                                                                                                                  |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `min`           | Fewest holders each scope instance keeps (default `0`). Removing the last owner is refused.                                              |
| `max`           | Most holders an instance may have.                                                                                                       |
| `transferOnly`  | Once an instance has holders, the role only moves from one holder to another.                                                            |
| `assigns`       | Roles a holder may assign and revoke. Once any role declares `assigns`, this graph replaces the held-grant rule for `assignableRoles()`. |
| `for`           | Membership kinds (`Membership.via`) that may hold the role. A membership with another `via`, or none, grants nothing through it.         |
| `exclusiveWith` | Roles nobody may hold together with this one in the same instance (PD018).                                                               |
| `meta.audience` | The surface the role's holders use; `permdock.audiences()` and `snapshot.audiences` report it and never grant.                           |

`min`, `max` and `transferOnly` need a named-scope `on`.

## Checking a role change

```ts
import { decideRoleChange } from "permdock";
const result = decideRoleChange(permdock, {
  kind: "assign", // 'assign' | 'revoke' | 'transfer'
  role: roles.admin,
  scope: "organization",
  id: "o_acme",
  target: { id: "u_bob", via: "staff", roles: ["member"] }, // their membership there now
  holders: await countHolders(memberships, {
    scope: "organization",
    id,
    role: "owner",
  }), // from MembershipSource.list
});
// { outcome: 'granted', change, role } or { outcome: 'denied', change, denials }
```

The actor is the instance's own subject; nothing in the change stands in for it. `decideRoleChange` never writes. Without a valid `holders` count, a role with `min`, `max` or `transferOnly` is denied. Denial reasons: `last-holder`, `max-holders`, `transfer-only`, `not-assignable-by`, `self-demotion`, `not-allowed-for-membership`, `conflicting-role`.

For a role on a nested scope that the subject holds nothing at, pass `within` and `{ trusted: true }` only after loading the ancestors from the app's own store.

A role picker or a members-table row changes several roles at once. Use `decideRoleReplacement(permdock, { from, to, scope, id, target, holders })` for one swap and `decideRoleSet(permdock, { roles, scope, id, target, holders })` for every role the target holds afterwards. `target.roles` is required and `holders` is keyed by role name (`{ owner: 1 }`). Each revoke is checked against the roles held now and each assign against the roles held afterwards, so swapping two `exclusiveWith` roles passes. The answer is `{ outcome, assign, revoke, changes, denials? }`: write `revoke` then `assign`, and nothing when it is `denied`.

An invitation and a join run the same rules. `await decideInvitation(permdock, { scope, id, invitee: { email, via }, roles?, holders? })` answers the `invitation` to store in the app's own table; `await decideJoin(permdockOfInvitee, { invitation, email, emailVerified })` answers the `membership` to write, and `{ tenant, email, emailVerified }` joins by verified domain. `email` and `emailVerified` come from the identity provider, never from a request body. The tenant's rules are `settingsFor(tenant).memberships` on a `SettingsSource`: `verifiedDomains`, `defaultRole`, `joinByDomain`, `restrictInvitations`. A refused rule denies with `membership-policy` and `detail.rule` (`default-role`, `domain`, `email-unverified`, `invitee`, `join-disabled`, `unavailable`). PermDock stores no invitation: expiry and revocation stay in the app.

Generated RLS applies the same rules at commit, with triggers on the scope's `rls.memberships` table or on the tables of its `tableMembershipSource` / `junctionMembershipSource` sources (base tables, not views). Map `rls.memberships.scopes.<scope>.via` so the helpers apply `for`, and use `permdock_can_assign(role, organization_id::text)` in the membership table's own insert policy, or `permdock_can_assign_any(role, organization_id, 'organization', organization_id::text)` when the role may be a custom one. Set `rls.assignments` to have triggers check every client write to the membership tables, the global-roles table `rls.roles` and an invitations table, and `ownRole: 'refuse'` to refuse a client write to the caller's own row; never keep a hand-written trigger for either. The SQL is owned by the `permdock-data` skill.

## Custom roles

```ts
type CustomRole = {
  tenant: string; // absent when scope is 'global'
  scope?: string; // default: the first scope; 'global' for a platform role
  id?: string; // pins it to one instance
  name: string;
  includes?: string[]; // declared roles to start from
  grants?: { permission: string; effect?: "allow" | "deny"; level?: string }[];
};
```

- The ceiling of a scope is the code allows of the declared roles marked `assignable` in that scope. A custom role never exceeds it, and hosted grants never widen it.
- An own allow inherits the conditions of the ceiling grants for that permission. To keep a narrower condition ("own posts only"), include the declared role that has it.
- A resource may declare `levels: { own: { ownerId: principal.id }, team: { teamId: { in: principal.teamIds } }, all: {} }`. A grant `{ permission: 'job.read', level: 'team' }` ANDs that condition into the ceiling grant. An undeclared level, or a level on a collection action, is dropped as `unknown-level` and removes the permission; a level on a deny is `condition-not-allowed`. `permdock.assignableLevels(leaf)` lists the levels the subject may hand out. Levels are unordered: holding `team` does not hand out `own`. Add `orderedLevels: true` to the resource when the levels nest from narrowest to widest in declaration order; a held level then also hands out every earlier one, and evaluation is unchanged.
- A resource for data-defined record types (one generic table of tenant-defined objects) declares `qualifier: { field: 'objectType' }`. A grant `{ permission: 'customRecord.read', qualifier: 'horse' }` ANDs `objectType = 'horse'` into the ceiling grant. Pass a `QualifierSource` as `qualifiers` to `getPermDock` (`known({ resource, tenant, values })` over the app's types table; `memoryQualifierSource` in tests) and a `(resource, value, tenant) => boolean` check as `qualifiers` to `decideCustomRole`, `validateCustomRole`, `snapshotFor` and `customRoleRecord`. Without them every qualified grant is `unknown-qualifier` and reaches nothing. An unknown value drops only that grant; a qualifier on a resource without one removes the permission. Holding a permission only at a qualifier hands out nothing of it. Generated RLS needs `rls.qualifiers.<resource>: { table, column, tenant? }` in `database` mode.
- An own deny removes the permission from this custom role only. Deny it in code when it must win across roles.
- Pass a `CustomRoleSource` (`memoryCustomRoleSource(roles)` in tests), or a `CustomRoleSourceFactory` `(subject) => CustomRoleSource` when the source reads one principal's roles, as `customRoles` on `createPermDock` or any adapter. To add every role of a tenant on a role-management request, `await permdock.derive({ customRoles })` instead of building a second instance. Build it with `customRoleSource({ rolesFor })`, where `rolesFor(tenant)` reads every custom role of the tenant, not only the held ones: `assignableRoles` and `decideRoleChange` see only what the source returns. `{ read: 'held', policy }` skips the read on requests that never manage roles. Check it with `testCustomRoleSource(source, { every })`.
- `permdock.assignableRoles({ tenant })` lists declared roles, then the tenant's custom roles whose every permission and level the subject may hand out at the custom role's scope. `decideRoleChange` assigns and revokes a custom role like a declared one, with no holder count; it inherits `for` and `exclusiveWith` from its included roles.
- `permdock.assignablePermissions({ tenant })` is the ceiling intersected with what the subject holds. `useAssignablePermissions()` in `permdock/react` builds the editor from it.
- The save action runs `decideCustomRole(permdock, role)` and refuses the role on `denied`: `validateCustomRole` dropped an entry (`dropped`), or the role allows a key or level the editor may not hand out (`beyond`). A shared role answers `unsupported`; check it with `validateCustomRole`. `dropped` names each entry left out (`unknown-permission`, `outside-ceiling`, `condition-not-allowed`, `unknown-level`, `unknown-role`).
- A platform custom role (`scope: 'global'`, no `tenant`, `team` or `id`) is held through `principal.roles` and capped by the allows of declared global roles marked `assignable`. `CustomRoleSource.globalRoles({ held })` returns them; `customRoleSource(reader, { read: 'held', policy })` skips that read while every held global role is declared.
- A shared custom role (`shared: true`, no `tenant`, `team` or `id`; `scope` below global, default the first) is defined once by the platform and held by name on a membership of its scope in any tenant. `CustomRoleSource.sharedRoles({ held })` returns them. Its name wins over a tenant custom role's: pass the shared roles to `validateCustomRole(policy, role, { shared })` in the save action, which refuses a clash with `name-taken`. Require a `meta.manageRoles` permission held through a global role before saving one.
- A stored grant under a key renamed with `definePermissions(..., { renamed })` still resolves; `validateCustomRole` lists it in `renamed` as `{ from, to }`, and `permdock doctor` PD055 prints the `update` that rewrites it.
- For generated RLS, set `rls.customRoles: true` and run `permdock generate --only rls`. Platform roles are rows with `scope = 'global'` and a null `tenant_id`, or the top-level `role_grants` claim in `jwt` mode. With levels, `custom_role_permissions` gains a `level` column and the claim writes `key@level`.
- To adopt custom roles the app already stores in its own tables, set `rls.customRoles.from` and `rls.customRoleWrites.roles`, then set `rls({ seeds: { backfill: '<migrations dir>/' } })` and run `permdock generate --only rls`. The migration saves each role through the trusted replace function, drops entries outside the ceiling with a warning, and skips roles that already have rows; never write the copy by hand ([backfill](https://permdock.com/docs/cli/rls#backfill-from-existing-tables)).
- To keep the copy current instead of copying once, set `rls.customRoles.from.sync: 'trigger'`: after-row triggers on the app's permission and include tables rewrite the copy through the trusted replace function. Before-row triggers hold a signed-in write to the checks of `permdock_replace_custom_role_grants` against the copy as it stood before the statement, so a member who manages roles cannot add a permission they lack, even to a role they hold. A write path of your own calls the stable `permdock_custom_role_guard(p_tenant, p_scope, p_scope_id, p_role)` first, then `permdock_custom_role_beyond(p_tenant, p_scope, p_scope_id, p_allow, p_deny, p_include)` on the new entries only, from a `security definer` trigger that runs before the copy changes. The generated name guard on `rls.customRoleWrites.roles` refuses a tenant row named like a declared role (`declared-role`) or a shared role (`name-taken`). A stored entry is `<permission>[@<level>]`; check one with `parseCustomRoleEntry(policy, entry, { scope })` in process or `permdock_custom_role_entry_problem(p_scope, p_entry)` in SQL, which answer `unknown-permission`, `outside-ceiling` or `unknown-level`.
