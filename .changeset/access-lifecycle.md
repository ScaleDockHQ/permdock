---
"permdock": minor
---

BREAKING: a check for a tenant in the principal's `suspendedIn` or `disabledIn` is denied with the new reason `suspended`, where it answered `no-membership` (or `no-grant` for a principal with no other membership). `DenialReason` and `AccessOutcome` each gain the member `suspended`, so an exhaustive `switch` over either stops compiling until it handles it, and `accessOutcome` answers `suspended` before `no-membership`. A granted decision does not change, a matching `deny` still answers `deny`, and RLS is unchanged. Snapshots carry `suspendedIn` and `disabledIn` on `subject.principal` as optional fields of `v: 3`, so the client answers the same reason.

BREAKING: `DenialReason` also gains `membership-policy`, which only `decideInvitation` and `decideJoin` answer. An exhaustive `switch` over `DenialReason` needs that case too.

Access lifecycle, all additive:

- `permdock/next`: `createPermDock` and `requirePermission` take `outcomes`, one handler per refusing `AccessOutcome`, such as `{ anonymous: () => redirect("/login") }`. A handler runs after `onDenied`; one that returns leaves the default interrupt in place.
- A refused `protectAction` result carries `outcome`, the `AccessOutcome` of the decision that refused it, and `code: "read-only-actor"` when the actor is `readOnly` and the permission writes.
- `resource({ self: true })` marks a resource whose rows are principals. An instance check with no row reads the principal's own row, on the server and from a snapshot.
- `PrincipalSource` takes an optional `display(ids)`, which answers a name per principal id. The approval prompt (`approvalPrompt(request, { display })`), MCP elicitation and access review items read it. `Principal` still carries no display field.
- `decideInvitation(permdock, request)` and `decideJoin(permdock, request)` decide an invitation and a join with the `decideRoleChange` rules. `TenantSettings.memberships` holds `verifiedDomains`, `defaultRole`, `joinByDomain` and `restrictInvitations`. Storing the invitation and the membership stays with the application.
- `accessSummary(permdock, principalId)` answers the memberships, roles and permissions one member holds in the active tenant, or `null`. `MembershipSource` takes an optional `lastUsed({ tenant, principals })`, which feeds `AccessSummary.lastUsedAt` and `AccessReviewItem.lastUsedAt`; `memoryMembershipSource(entries, { lastUsed })` answers it.
- `permdock/scim`: `directoryMembershipSource(store, { nestedGroups: true })` also reads the groups that hold the user's groups, 8 levels up, or `{ depth }` levels up to 32. A group counts once and a group past the bound grants nothing.
- Presets gain the `invitations` feature, which writes `src/invitations.ts`, and the `@permdock` registry adds the `invite-member-form` and `access-summary` recipes.
