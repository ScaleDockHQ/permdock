import type { Denial } from "./decision.ts";
import type { ResourceNode } from "./permission-types.ts";
import type { GrantScope } from "./policy-types.ts";
import type { Scope } from "./scopes.ts";
import type { Membership, Principal, Subject } from "./subject.ts";

import { expiredAt } from "./expiry.ts";
import { sameId } from "./ids.ts";
import { isFieldRelation } from "./resource-relations.ts";
import {
  activeFor,
  customRoleOwnerOf,
  findScope,
  resolveScope,
  rootScope,
  scopeChain,
  scopeIdOf,
  tenantOf,
} from "./scopes.ts";
import { epochSeconds } from "./time.ts";

export { activeFor };

export function nowSeconds(now?: number): number {
  return now ?? epochSeconds();
}

export function isMembershipExpired(
  membership: Membership,
  now?: number,
): boolean {
  return expiredAt(membership, now ?? nowSeconds());
}

/** The instances of the first scope the subject holds a live membership in. */
export function tenantsOf(
  principal: Principal | null,
  scopes: readonly Scope[],
  now?: number,
): readonly string[] {
  if (principal === null) {
    return [];
  }
  const tenants = new Set<string>();
  for (const membership of principal.memberships ?? []) {
    if (isMembershipExpired(membership, now)) {
      continue;
    }
    const tenant = tenantOf(membership, scopes);
    if (tenant !== undefined) {
      tenants.add(tenant);
    }
  }
  return [...tenants];
}

/**
 * The instances that own custom roles the subject holds a live membership in:
 * first-scope tenants and managing-scope instances.
 */
export function customRoleOwnersOf(
  principal: Principal | null,
  scopes: readonly Scope[],
  now?: number,
): readonly string[] {
  if (principal === null) {
    return [];
  }
  const owners = new Set<string>();
  for (const membership of principal.memberships ?? []) {
    if (isMembershipExpired(membership, now)) {
      continue;
    }
    const owner = customRoleOwnerOf(membership, scopes);
    if (owner !== undefined) {
      owners.add(owner);
    }
  }
  return [...owners];
}

/**
 * The role names a subject holds under a custom-role owner (a tenant or a
 * managing-scope instance), for every owner: the memberships are read once, on
 * the first question, at one instant. Each answer is a new list.
 */
export function heldRoleNamesByOwner(
  principal: Principal | null,
  scopes: readonly Scope[],
): (owners: readonly string[]) => readonly string[] {
  let byOwner: Map<string, Membership[]> | undefined;
  return (owners) => {
    if (byOwner === undefined) {
      const now = nowSeconds();
      byOwner = new Map();
      for (const membership of principal?.memberships ?? []) {
        if (
          isMembershipExpired(membership, now) ||
          membership.keep !== undefined
        ) {
          continue;
        }
        const held = customRoleOwnerOf(membership, scopes);
        if (held === undefined) {
          continue;
        }
        const group = byOwner.get(held);
        if (group === undefined) {
          byOwner.set(held, [membership]);
        } else {
          group.push(membership);
        }
      }
    }
    // A batch needs one union in owner order, even when a later membership
    // contributes another role to the first owner.
    const names = new Set<string>();
    for (const owner of owners) {
      for (const membership of byOwner.get(owner) ?? []) {
        for (const name of membership.roles) {
          names.add(name);
        }
      }
    }
    return [...names];
  };
}

/**
 * `requested` when a live membership sits in that instance of the first scope;
 * never a default.
 */
export function resolveActiveTenant(
  principal: Principal,
  requested: string | undefined,
  scopes: readonly Scope[],
  now?: number,
): string | undefined {
  if (requested === undefined) {
    return principal.tenant;
  }
  const memberships = principal.memberships ?? [];
  const match = memberships.some(
    (membership) =>
      !isMembershipExpired(membership, now) &&
      tenantOf(membership, scopes) === requested,
  );
  return match ? requested : undefined;
}

/**
 * One instance of a declared non-root scope that `permdock.within(scope, id)`
 * (and `team(id)`, for the second scope) selected.
 */
export type Within = { readonly scope: string; readonly id: string };

/**
 * `permdock.within(scope, id)`: only memberships inside that instance, which
 * are the memberships of `scope` with that id and those of a scope below it
 * whose `within` names it. A scope the policy does not declare, the root scope
 * and a managing scope select nothing, so the instance holds nothing.
 */
export function inWithin(
  membership: Membership,
  scopes: readonly Scope[],
  within: Within | undefined,
): boolean {
  if (within === undefined) {
    return true;
  }
  const selected = findScope(scopes, within.scope);
  return (
    selected !== undefined &&
    selected.name !== rootScope(scopes) &&
    selected.manages === undefined &&
    scopeIdOf(membership, selected.name) === within.id
  );
}

/**
 * Whether `resource` declares a `memberOf` relation to `scope` on `field`: its
 * rows are partitioned by that scope, so a row without the field matches no
 * membership.
 */
export function relatesTo(
  resource: ResourceNode | undefined,
  field: string,
  scope: string,
  scopes: readonly Scope[],
): boolean {
  if (resource === undefined) {
    return false;
  }
  return Object.values(resource.relations).some(
    (relation) =>
      isFieldRelation(relation) &&
      relation.field === field &&
      relation.memberOf !== undefined &&
      resolveScope(scopes, relation.memberOf) === scope,
  );
}

/** The fields of `resource`'s `memberOf` relations to `scope`. */
export function memberOfFields(
  resource: ResourceNode,
  scope: string,
  scopes: readonly Scope[],
): readonly string[] {
  const fields = new Set<string>();
  for (const relation of Object.values(resource.relations)) {
    if (
      isFieldRelation(relation) &&
      relation.memberOf !== undefined &&
      resolveScope(scopes, relation.memberOf) === scope
    ) {
      fields.add(relation.field);
    }
  }
  return [...fields];
}

/**
 * The field of `resource` that holds `scope`'s instance id: the scope's `key`
 * when one of the resource's `memberOf` relations names it, otherwise the field
 * of its one `memberOf` relation to the scope. A table whose own id is the
 * instance (`organizations.id`) declares `{ self: { field: 'id', memberOf:
 * 'organization' } }`.
 */
export function scopeField(
  resource: ResourceNode | undefined,
  scope: string,
  scopes: readonly Scope[],
): string | undefined {
  const key = findScope(scopes, scope)?.key;
  if (resource === undefined) {
    return key;
  }
  const fields = memberOfFields(resource, scope, scopes);
  if (key !== undefined && fields.includes(key)) {
    return key;
  }
  return fields.length === 1 ? fields[0] : key;
}

/** The scopes that partition `resource`, from its `memberOf` relations. */
export function partitionsOf(
  resource: ResourceNode,
  scopes: readonly Scope[],
): readonly string[] {
  return scopes
    .filter((scope) => {
      const field = scopeField(resource, scope.name, scopes);
      return (
        field !== undefined && relatesTo(resource, field, scope.name, scopes)
      );
    })
    .map((scope) => scope.name);
}

export type RowScope =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: "tenant-mismatch" | "scope" };

/**
 * Whether `row` lies inside a named membership's instance: for the scope and
 * each ancestor, outermost first, a row that carries the scope's key (or whose
 * resource declares it) must hold the membership's id for it. There is no
 * cascade: the membership's own scope is checked, never a scope below it.
 */
export function rowInScope(
  membership: Membership,
  scopes: readonly Scope[],
  row: unknown,
  partitioned: (scope: string, key: string) => boolean,
  fieldOf: (scope: string) => string | undefined,
): RowScope {
  if (
    membership.scope === undefined ||
    row === null ||
    typeof row !== "object"
  ) {
    return { ok: true };
  }
  const root = rootScope(scopes);
  const chain = scopeChain(scopes, membership.scope).toReversed();
  for (const name of chain) {
    const key = fieldOf(name);
    if (key === undefined) {
      continue;
    }
    // SAFETY: row is a non-null object checked above and key is its own property; value stays unknown.
    const value = Object.hasOwn(row, key)
      ? (row as Record<string, unknown>)[key]
      : undefined;
    if (
      (value !== undefined || partitioned(name, key)) &&
      !sameId(value, scopeIdOf(membership, name))
    ) {
      return { ok: false, reason: name === root ? "tenant-mismatch" : "scope" };
    }
  }
  return { ok: true };
}

/**
 * Whether a membership answers an instance check for `row`: any membership with
 * a row object, otherwise only the first scope or a membership of the scope
 * whose instance `within(scope, id)` selected.
 */
export function nestedAppliesWithoutRow(
  membership: Membership,
  scopes: readonly Scope[],
  row: unknown,
  within: Within | undefined,
): boolean {
  if (row !== null && typeof row === "object") {
    return true;
  }
  return (
    membership.scope === rootScope(scopes) ||
    (within !== undefined && membership.scope === within.scope)
  );
}

/**
 * Whether the tenant the subject asked for is one `suspendedIn` or `disabledIn`
 * lists.
 */
function inSuspendedTenant(principal: Principal): boolean {
  const requested = principal.unheldTenant ?? principal.tenant;
  return requested !== undefined && isSuspendedIn(principal, requested);
}

/**
 * Whether `suspendedIn` or `disabledIn` lists `tenant`. The lists come from
 * claims and from a snapshot, so anything but a list of ids answers false.
 */
export function isSuspendedIn(principal: Principal, tenant: string): boolean {
  const listed = (list: unknown): boolean =>
    Array.isArray(list) && list.includes(tenant);
  return listed(principal.suspendedIn) || listed(principal.disabledIn);
}

/** The reason for a membership the subject does not hold. */
export function missingMembership(
  principal: Principal,
): "suspended" | "no-membership" {
  return inSuspendedTenant(principal) ? "suspended" : "no-membership";
}

/**
 * `denials` led by `suspended` when the subject asked for a suspended tenant
 * and no denial says so. A principal whose only tenant is suspended holds no
 * membership a candidate could name, so the exit that found no allow adds it.
 */
export function suspensionFirst(
  principal: Principal | null,
  denials: readonly Denial[],
): readonly Denial[] {
  if (
    principal === null ||
    !inSuspendedTenant(principal) ||
    denials.some((denial) => denial.reason === "suspended")
  ) {
    return denials;
  }
  return [{ role: null, reason: "suspended" }, ...denials];
}

export type ScopeMatch =
  | { readonly ok: true; readonly membership?: Membership }
  | {
      readonly ok: false;
      readonly reason:
        | "tenant-mismatch"
        | "no-membership"
        | "suspended"
        | "no-tenant"
        | "scope"
        | "expired-membership"
        | "relation-depth"
        | "relation-unavailable";
    };

/**
 * Whether a resource-role membership reaches the row through the self-parent
 * chain.
 */
export type ResourceRoleWalk = (
  membership: Membership,
  row: unknown,
) => boolean | "relation-depth" | "relation-unavailable";

export function matchScopedMembership(
  subject: Subject,
  scope: GrantScope,
  roleName: string,
  row: unknown,
  scopes: readonly Scope[],
  resource: ResourceNode | undefined,
  resources: ReadonlyMap<string, ResourceNode>,
  now: number,
  rolesOf: (membership: Membership) => readonly string[] = (membership) =>
    membership.roles,
  within?: Within,
  walk?: ResourceRoleWalk,
  instance = false,
  only?: string,
  tenantCandidates?: readonly Membership[],
): ScopeMatch {
  if (scope === "global") {
    return { ok: true };
  }
  if (only !== undefined && scope !== only) {
    return { ok: false, reason: "scope" };
  }
  const principal = subject.principal;
  if (principal === null) {
    return { ok: false, reason: "no-membership" };
  }
  const root = rootScope(scopes);
  const declared =
    typeof scope === "string" && findScope(scopes, scope) !== undefined;
  // The root scope when `activeFor` holds a membership at `scope` to the
  // active tenant: the same answer for every membership at that scope.
  const activeRoot =
    typeof scope === "string" &&
    declared &&
    root !== undefined &&
    (scope === root || scopeChain(scopes, scope).includes(root))
      ? root
      : undefined;
  // Resource roles and managing scopes are independent of the active tenant.
  const memberships =
    (activeRoot === undefined ? undefined : tenantCandidates) ??
    principal.memberships ??
    [];
  let sawExpired = false;
  let sawWrongScope = false;
  let sawTenantMismatch = false;
  let sawNoTenant = false;
  let sawGraph: "relation-depth" | "relation-unavailable" | undefined;
  for (const membership of memberships) {
    if (!rolesOf(membership).includes(roleName)) {
      continue;
    }
    if (isMembershipExpired(membership, now)) {
      sawExpired = true;
      continue;
    }
    if (typeof scope === "string") {
      if (
        !declared ||
        membership.scope !== scope ||
        !inWithin(membership, scopes, within)
      ) {
        continue;
      }
      if (
        activeRoot !== undefined &&
        (principal.tenant === undefined ||
          scopeIdOf(membership, activeRoot) !== principal.tenant)
      ) {
        sawNoTenant ||=
          principal.tenant === undefined &&
          principal.unheldTenant === undefined;
        continue;
      }
      if (
        instance &&
        !nestedAppliesWithoutRow(membership, scopes, row, within)
      ) {
        sawWrongScope = true;
        continue;
      }
      const inside = rowInScope(
        membership,
        scopes,
        row,
        (name, key) => relatesTo(resource, key, name, scopes),
        (name) => scopeField(resource, name, scopes),
      );
      if (!inside.ok) {
        if (inside.reason === "tenant-mismatch") {
          sawTenantMismatch = true;
        } else {
          sawWrongScope = true;
        }
        continue;
      }
      return { ok: true, membership };
    }
    if (membership.on === undefined) {
      continue;
    }
    if (
      matchResourceMembership(
        membership,
        scope.resource,
        row,
        resource,
        resources,
      )
    ) {
      return { ok: true, membership };
    }
    const walked =
      walk !== undefined &&
      (membership.on.resource === scope.resource ||
        membershipField(
          resources.get(scope.resource),
          membership.on.resource,
          resources,
        ) !== undefined)
        ? walk(membership, row)
        : false;
    if (walked === true) {
      return { ok: true, membership };
    }
    if (walked !== false) {
      sawGraph ??= walked;
    }
    sawWrongScope = true;
  }
  if (sawGraph !== undefined) {
    return { ok: false, reason: sawGraph };
  }
  if (
    scope === root &&
    principal.tenant !== undefined &&
    !memberships.some(
      (membership) =>
        tenantOf(membership, scopes) === principal.tenant &&
        !isMembershipExpired(membership, now),
    )
  ) {
    return { ok: false, reason: missingMembership(principal) };
  }
  if (sawTenantMismatch) {
    return { ok: false, reason: "tenant-mismatch" };
  }
  if (sawNoTenant && !sawWrongScope) {
    return { ok: false, reason: "no-tenant" };
  }
  if (sawExpired && !sawWrongScope) {
    return { ok: false, reason: "expired-membership" };
  }
  if (sawWrongScope) {
    return { ok: false, reason: "scope" };
  }
  return { ok: false, reason: missingMembership(principal) };
}

function matchResourceMembership(
  membership: Membership,
  roleResource: string,
  row: unknown,
  resource: ResourceNode | undefined,
  resources: ReadonlyMap<string, ResourceNode>,
): boolean {
  const on = membership.on;
  if (on === undefined) {
    /* v8 ignore next */
    return false;
  }
  if (row === null || typeof row !== "object") {
    return false;
  }
  if (
    on.resource !== roleResource &&
    membershipField(resources.get(roleResource), on.resource, resources) ===
      undefined
  ) {
    return false;
  }
  const field = membershipField(resource, on.resource, resources);
  // SAFETY: row is a non-null object checked above; the read value is only compared with on.id.
  return (
    field !== undefined &&
    sameId((row as Record<string, unknown>)[field], on.id)
  );
}

/**
 * The row field that holds the id of a `membershipResource` membership: the
 * row's own id field when the row is of that resource, the declared parent
 * field of the matching ancestor otherwise (the row carries it, never a walk-up
 * query), `undefined` when the resource is not on the row's chain.
 */
export function membershipField(
  resource: ResourceNode | undefined,
  membershipResource: string,
  resources: ReadonlyMap<string, ResourceNode>,
): string | undefined {
  if (resource === undefined) {
    return undefined;
  }
  if (resource.name === membershipResource) {
    return resource.id ?? "id";
  }
  let current: ResourceNode | undefined = resource;
  const seen = new Set<string>();
  while (current?.parent !== undefined && !seen.has(current.name)) {
    seen.add(current.name);
    if (current.parent.resource === membershipResource) {
      return current.parent.field;
    }
    current = resources.get(current.parent.resource);
  }
  return undefined;
}
