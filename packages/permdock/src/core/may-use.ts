import type { ExpandedView } from "./expanded-view.ts";
import type { PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { ResourceNode } from "./permission-types.ts";
import type { Scope } from "./scopes.ts";
import type { ExpandedSnapshot, SnapshotGrant } from "./snapshot-types.ts";
import type { Delegation } from "./subject.ts";

import { compact } from "./compact.ts";
import {
  coveredByDelegation,
  interactiveOnlyRefuses,
  readOnlyActorRefuses,
} from "./delegation.ts";
import { expandedViewOf } from "./expanded-view.ts";
import { getResource } from "./permission-registry.ts";
import { resolveScope, scopeList, tenantOf } from "./scopes.ts";
import { expandSnapshot } from "./snapshot-compact.ts";
import { grantsOf } from "./snapshot-index.ts";
import {
  isMembershipExpired,
  nowSeconds,
  partitionsOf,
  relatesTo,
  scopeField,
} from "./tenancy.ts";
import { isActive, readWireValidity } from "./validity.ts";

function delegationMayCover(
  permission: Permission,
  delegation: Delegation | undefined,
  hasActor: boolean,
): boolean {
  const identifiers = [
    ...(delegation?.access ?? []),
    ...(delegation?.authorizationDetails ?? []),
  ].flatMap((entry) =>
    typeof entry === "object" &&
    entry !== null &&
    typeof entry["identifier"] === "string"
      ? [entry["identifier"]]
      : [],
  );
  return [undefined, ...identifiers].some(
    (id) =>
      coveredByDelegation(permission, delegation, id, hasActor) === undefined,
  );
}

function blocksEveryRow(grant: SnapshotGrant): boolean {
  return (
    grant.effect === "deny" &&
    grant.where === undefined &&
    grant.check === undefined &&
    grant.portable !== false &&
    grant.fields === undefined &&
    (grant.scope === undefined || grant.scope === "tenant")
  );
}

/** The limits a wider token would not lift. */
function withinCeiling(
  permdock: PermDock,
  permission: Permission,
  ceiling: readonly string[] | undefined,
): boolean {
  return (
    (ceiling === undefined || ceiling.includes(permission.key)) &&
    !readOnlyActorRefuses(permdock.subject.actor, permission) &&
    !interactiveOnlyRefuses(permdock.subject, permission)
  );
}

function withinDelegation(
  permdock: PermDock,
  permission: Permission,
  ceiling: readonly string[] | undefined,
): boolean {
  return (
    withinCeiling(permdock, permission, ceiling) &&
    delegationMayCover(
      permission,
      permdock.subject.delegation,
      permdock.subject.actor !== undefined && ceiling === undefined,
    )
  );
}

/** Only wrappers and snapshot instances need the wire decoder. */
function readView(permdock: PermDock): ExpandedView {
  return (key) =>
    expandedViewOf(permdock)?.(key) ??
    expandSnapshot(
      key === undefined
        ? permdock.snapshot()
        : permdock.snapshot({ tenants: "all" }),
    );
}

/**
 * Whether the subject's delegation, its delegated ceiling and a read-only actor
 * leave `permission` within reach, whatever the grants say. A hint, never a
 * decision.
 */
export function delegationAllows(
  permdock: PermDock,
  permission: Permission,
): boolean {
  try {
    const snapshot = readView(permdock)();
    return withinDelegation(permdock, permission, snapshot.delegated);
  } catch {
    return false;
  }
}

/**
 * Whether `permission` could be granted to this instance's subject for some
 * row: the grants its snapshot carries for the active tenant, minus an
 * unconditional deny, within its delegation. A listing hint for tools and
 * skills, never a decision; the call itself is decided in full.
 */
export function mayUse(permdock: PermDock, permission: Permission): boolean {
  return mayUseOf(permdock)(permission);
}

/**
 * Whether the token's OAuth scopes are all that keeps `permission` from this
 * subject: the grants reach it for some row, and no other limit on the caller
 * refuses it. The case for an `insufficient_scope` challenge.
 */
export function lacksOnlyScope(
  permdock: PermDock,
  permission: Permission,
): boolean {
  if (permdock.subject.delegation?.scopes === undefined) {
    return false;
  }
  try {
    const view = readView(permdock)();
    const { delegated } = view;
    return (
      !withinDelegation(permdock, permission, delegated) &&
      withinCeiling(permdock, permission, delegated) &&
      grantsReach(permdock, permission, view)
    );
  } catch {
    return false;
  }
}

/**
 * `mayUse` for one instance, reading the instance snapshot on the first call
 * only: a tool listing asks once per tool.
 */
export function mayUseOf(
  permdock: PermDock,
): (permission: Permission) => boolean {
  return mayUseFrom(readView(permdock), permdock);
}

export function mayUseFrom(
  read: ExpandedView,
  permdock: PermDock,
): (permission: Permission) => boolean {
  let view: ExpandedSnapshot | undefined;
  return (permission) => {
    try {
      view ??= read();
      return (
        withinDelegation(permdock, permission, view.delegated) &&
        grantsReach(permdock, permission, view)
      );
    } catch {
      return false;
    }
  };
}

/** Whether a grant allows `permission` for some row, whatever the token says. */
function grantsReach(
  permdock: PermDock,
  permission: Permission,
  snapshot: ExpandedSnapshot,
): boolean {
  return reachingAllows(permdock, permission, snapshot).length > 0;
}

/**
 * What a listing reads about `permission` without a row: the allows that reach
 * it (none under an unconditional deny) and whether the delegation leaves it
 * within reach. A failure reads as no allow.
 */
export function reachOf(
  permdock: PermDock,
): (permission: Permission) => {
  readonly allows: readonly SnapshotGrant[];
  readonly delegated: boolean;
} {
  const read = readView(permdock);
  let view: ExpandedSnapshot | undefined;
  return (permission) => {
    try {
      view ??= read();
      return {
        allows: reachingAllows(permdock, permission, view),
        delegated: withinDelegation(permdock, permission, view.delegated),
      };
    } catch {
      return { allows: [], delegated: false };
    }
  };
}

/** The allows of `permission` for some row; none under an unconditional deny. */
function reachingAllows(
  permdock: PermDock,
  permission: Permission,
  snapshot: ExpandedSnapshot,
): readonly SnapshotGrant[] {
  const tenant = permdock.subject.principal?.tenant;
  const scopes = scopeList(snapshot.scopes);
  const grants = grantsOf(snapshot, permission.key).filter((grant) => {
    const owner =
      grant.membership === undefined
        ? undefined
        : tenantOf(grant.membership, scopes);
    // A tenant the subject does not hold is not "no tenant".
    return (
      owner === undefined ||
      (permdock.subject.principal?.unheldTenant === undefined &&
        (tenant === undefined || owner === tenant))
    );
  });
  if (grants.some(blocksEveryRow)) {
    return [];
  }
  return grants.filter((grant) => grant.effect === "allow");
}

function isConditioned(grant: SnapshotGrant): boolean {
  return (
    grant.where !== undefined ||
    grant.check !== undefined ||
    grant.validity !== undefined ||
    grant.portable === false
  );
}

export type PermittedIdsOptions = {
  readonly within?: string;
  readonly conditioned?: boolean;
};

/**
 * The instances of `scope` in which the subject holds `permission`, from its
 * live memberships of exactly that scope, within its delegation: by default
 * those with an allow that carries no row condition (`where`, `check`, a
 * validity window or a non-portable test; a `fields` limit is not a row
 * condition), minus the instances any deny of the permission reaches. The
 * in-process mirror of the SQL `permitted_<scope>_ids_by_permission`. With
 * `conditioned: true` it also lists the instances where a conditioned allow
 * applies, minus only unconditional denies, as
 * `permitted_<scope>_ids_by_permission(p_permission, true)` does. A listing,
 * never a decision: a row's own check still runs `can`.
 */
export function permittedIds(
  permdock: PermDock,
  permission: Permission,
  scope: string,
  options?: PermittedIdsOptions,
): readonly string[] {
  return permittedIdsFrom(
    readView(permdock),
    permdock,
    permission,
    scope,
    options,
  );
}

export function permittedIdsFrom(
  read: ExpandedView,
  permdock: PermDock,
  permission: Permission,
  scope: string,
  options: PermittedIdsOptions = {},
): readonly string[] {
  try {
    return permittedIdsIn(
      read(permission.key),
      permdock,
      permission,
      scope,
      options,
    );
  } catch {
    return [];
  }
}

function permittedIdsIn(
  snapshot: ExpandedSnapshot,
  permdock: PermDock,
  permission: Permission,
  scope: string,
  options: PermittedIdsOptions,
): readonly string[] {
  const scopes = scopeList(snapshot.scopes);
  const name = resolveScope(scopes, scope);
  if (
    name === undefined ||
    !withinDelegation(permdock, permission, snapshot.delegated)
  ) {
    return [];
  }
  const conditioned = options.conditioned === true;
  const now = nowSeconds();
  const allowed = new Set<string>();
  const denied = new Set<string>();
  for (const grant of snapshot.grants) {
    const membership = grant.membership;
    if (
      grant.permission !== permission.key ||
      grant.scope !== name ||
      membership?.scope !== name ||
      membership.id === undefined ||
      isMembershipExpired(membership, now) ||
      (options.within !== undefined &&
        tenantOf(membership, scopes) !== options.within)
    ) {
      continue;
    }
    if (grant.effect === "deny") {
      if (!conditioned || !isConditioned(grant)) {
        denied.add(membership.id);
      }
    } else if (
      (conditioned || !isConditioned(grant)) &&
      isActive(readWireValidity(grant.validity), now)
    ) {
      allowed.add(membership.id);
    }
  }
  return [...allowed].filter((id) => !denied.has(id)).toSorted();
}

export type PermittedScopeIdsOptions = {
  /**
   * The tenant the instances lie in. Defaults to the active tenant; with none,
   * every tenant the subject holds.
   */
  readonly tenant?: string;
  /**
   * The scope whose instances to list. Defaults to the outermost scope the
   * permission's resource is partitioned by, else the first scope.
   */
  readonly scope?: string;
  /** As `PermittedIdsOptions.conditioned`. */
  readonly conditioned?: boolean;
};

/** The resource node of `permission`; none on an instance built from a snapshot. */
function nodeOf(
  permdock: PermDock,
  permission: Permission,
): ResourceNode | undefined {
  try {
    return getResource(permdock.permissions, permission.resource);
  } catch {
    return undefined;
  }
}

/**
 * The scope a listing of `permission` reads, and the scopes it resolves
 * against.
 */
function listingScope(
  snapshot: ExpandedSnapshot,
  permdock: PermDock,
  permission: Permission,
  scope: string | undefined,
): { readonly name: string; readonly scopes: readonly Scope[] } | undefined {
  const scopes = scopeList(snapshot.scopes);
  if (scope !== undefined) {
    const name = resolveScope(scopes, scope);
    return name === undefined ? undefined : { name, scopes };
  }
  const node = nodeOf(permdock, permission);
  const name =
    (node === undefined ? undefined : partitionsOf(node, scopes)[0]) ??
    scopes[0]?.name;
  return name === undefined ? undefined : { name, scopes };
}

/**
 * The instances of one scope, within one tenant, in which the subject holds
 * `permission`: `permittedIds` for the scope the permission's resource lies in,
 * the in-process mirror of the SQL `permitted_<scope>_id_array`. A listing,
 * never a decision.
 */
export function permittedScopeIds(
  permdock: PermDock,
  permission: Permission,
  options?: PermittedScopeIdsOptions,
): readonly string[] {
  return permittedScopeIdsFrom(
    readView(permdock),
    permdock,
    permission,
    options,
  );
}

export function permittedScopeIdsFrom(
  read: ExpandedView,
  permdock: PermDock,
  permission: Permission,
  options: PermittedScopeIdsOptions = {},
): readonly string[] {
  try {
    const snapshot = read(permission.key);
    const listing = listingScope(snapshot, permdock, permission, options.scope);
    if (listing === undefined) {
      return [];
    }
    return permittedIdsIn(
      snapshot,
      permdock,
      permission,
      listing.name,
      compact({
        within: options.tenant ?? permdock.subject.principal?.tenant,
        conditioned: options.conditioned,
      }),
    );
  } catch {
    return [];
  }
}

/**
 * Whether the rows of `permission`'s resource are the instances of `scope`
 * (`relations: { self: { field: 'id', memberOf: <scope> } }`), so an id alone
 * names the instance a grant is held on.
 */
function idsAreInstances(
  scope: string,
  scopes: readonly Scope[],
  node: ResourceNode | undefined,
): boolean {
  if (node === undefined) {
    return false;
  }
  const field = scopeField(node, scope, scopes);
  return (
    field !== undefined &&
    field === (node.id ?? "id") &&
    relatesTo(node, field, scope, scopes)
  );
}

/**
 * The ids, in the order given and each once, that name an instance of the
 * permission's scope on which the subject holds it, without loading rows. A
 * resource whose id is not a scope instance keeps nothing: its rows decide, so
 * use `filter` or `decideEach` with them. By default only grants with no row
 * condition count. A listing, never a decision.
 */
export function filterIds(
  permdock: PermDock,
  permission: Permission,
  ids: readonly string[],
): readonly string[] {
  return filterIdsFrom(readView(permdock), permdock, permission, ids);
}

export function filterIdsFrom(
  read: ExpandedView,
  permdock: PermDock,
  permission: Permission,
  ids: readonly string[],
): readonly string[] {
  if (ids.length === 0) {
    return [];
  }
  try {
    const snapshot = read(permission.key);
    const listing = listingScope(snapshot, permdock, permission, undefined);
    const node = nodeOf(permdock, permission);
    if (
      listing === undefined ||
      !idsAreInstances(listing.name, listing.scopes, node)
    ) {
      return [];
    }
    const held = new Set(
      permittedIdsIn(snapshot, permdock, permission, listing.name, {}),
    );
    return [...new Set(ids)].filter((id) => held.has(id));
  } catch {
    return [];
  }
}
