import type { Permission } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";
import type {
  ExpandedSnapshot,
  Snapshot,
  SnapshotGrant,
} from "./snapshot-types.ts";
import type { Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";

import { flattenGrantee } from "./grantee.ts";
import { findPermission } from "./permission-registry.ts";
import { findScope, resolveScope, rootScope, scopeList } from "./scopes.ts";
import { expandSnapshot } from "./snapshot-compact.ts";
import { evaluateSnapshot } from "./snapshot-evaluate.ts";
import { grantsOf } from "./snapshot-index.ts";
import { subjectFromSnapshot } from "./snapshot-subject.ts";

/** What `permdock.grantedPermissions()` lists permissions for. */
export type GrantedPermissionsOptions = {
  /** Default the active tenant. */
  readonly tenant?: string;
  /** Only memberships of this declared scope, or of this resource. */
  readonly scope?: string;
  /** Only the membership on this scope or resource instance. */
  readonly id?: string;
  /**
   * Also list what the subject could hold on some row of the tenant: a key a
   * role allows under a row condition, and a key a share, a relation or
   * `authenticated()` gives once the subject holds the grant's `requires`
   * there. A ceiling to mint credentials such as API keys against, never a
   * decision; the matching SQL is `reachable_<root>_ids_by_permission`.
   */
  readonly reachable?: boolean;
};

/** What `permdock.grantedPermissionSets()` lists permissions for. */
export type GrantedPermissionSetsOptions = Pick<
  GrantedPermissionsOptions,
  "scope" | "reachable"
> & {
  /** Default every tenant the subject is a member of (`permdock.tenants()`). */
  readonly tenants?: readonly string[];
};

/**
 * What `grantedPermissions()` lists in each of several tenants, with each
 * distinct list stored once: `sets[tenants[id]]` is the list of tenant `id`,
 * ordered by key.
 */
export type GrantedPermissionSets = {
  readonly sets: readonly (readonly Permission[])[];
  /** The index in `sets` of each tenant's list. */
  readonly tenants: Readonly<Record<string, number>>;
};

/** A separator no permission key holds. */
const KEY_SEPARATOR = "\u0000";

/**
 * `listOf(tenant)` for each of `tenants`, deduplicated: tenants that list the
 * same permissions share one set.
 */
export function permissionSetsOf(
  tenants: readonly string[],
  listOf: (tenant: string) => readonly Permission[],
): GrantedPermissionSets {
  const sets: (readonly Permission[])[] = [];
  const indexOf = new Map<string, number>();
  const byTenant = new Map<string, number>();
  for (const tenant of tenants) {
    if (byTenant.has(tenant)) {
      continue;
    }
    const listed = listOf(tenant).toSorted((left, right) =>
      left.key < right.key ? -1 : Number(left.key > right.key),
    );
    const signature = listed
      .map((permission) => permission.key)
      .join(KEY_SEPARATOR);
    let index = indexOf.get(signature);
    if (index === undefined) {
      index = sets.length;
      sets.push(Object.freeze(listed));
      indexOf.set(signature, index);
    }
    byTenant.set(tenant, index);
  }
  // fromEntries defines own properties, so a tenant named `__proto__` is a key like any other.
  return Object.freeze({
    sets: Object.freeze(sets),
    tenants: Object.freeze(Object.fromEntries(byTenant)),
  });
}

/**
 * Whether only global roles allow `permission`: it has at least one allow, and
 * every allow is granted to a role with no `on`. Read from the policy's
 * declared grants, never from the key; a custom role the policy does not
 * declare is not counted.
 */
export function isGlobalPermission(
  policy: Policy,
  permission: Permission,
): boolean {
  let allowed = false;
  for (const grant of policy.index.grantsByKey.get(permission.key) ?? []) {
    if (grant.effect !== "allow") {
      continue;
    }
    if (
      grant.scope !== "global" ||
      !flattenGrantee(grant.to).every(
        (item) => item.kind === "role" && item.scope === "global",
      )
    ) {
      return false;
    }
    allowed = true;
  }
  return allowed;
}

type ListingFilter = {
  readonly scope: string | undefined;
  readonly id: string | undefined;
};

function onInstance(entry: SnapshotGrant, options: ListingFilter): boolean {
  const { membership } = entry;
  if (membership === undefined) {
    return true;
  }
  if (
    options.scope !== undefined &&
    (membership.scope ?? membership.on?.resource) !== options.scope
  ) {
    return false;
  }
  return (
    options.id === undefined ||
    (membership.id ?? membership.on?.id) === options.id
  );
}

/**
 * Every permission a type-level check (`can(permission)` with no row) grants in
 * one tenant, listed in one pass over the grants `snapshot()` builds. A listing
 * to render and filter with, never a decision: a permission granted only
 * through the relationship graph or a time-bounded relation is left out, as in
 * a snapshot.
 */
export function grantedPermissionsOf(
  policy: Policy,
  input: Snapshot,
  options: GrantedPermissionsOptions = {},
): readonly Permission[] {
  return grantedPermissionsOfExpanded(policy, expandSnapshot(input), options);
}

/** `grantedPermissionsOf` for a snapshot already in the evaluator's flat form. */
export function grantedPermissionsOfExpanded(
  policy: Policy,
  snapshot: ExpandedSnapshot,
  options: GrantedPermissionsOptions = {},
): readonly Permission[] {
  return permissionListing(policy, snapshot).list(options);
}

type Candidates = {
  readonly permission: Permission;
  readonly grants:
    | readonly SnapshotGrant[]
    | Map<string | undefined, SnapshotGrant[]>;
};

function groupTenantGrants(
  grants: readonly SnapshotGrant[],
): Map<string | undefined, SnapshotGrant[]> {
  const groups = new Map<string | undefined, SnapshotGrant[]>();
  for (const grant of grants) {
    const id = grant.membership?.id;
    const group = groups.get(id);
    if (group === undefined) {
      groups.set(id, [grant]);
    } else {
      group.push(grant);
    }
  }
  return groups;
}

/**
 * Order comes from the first allow after the scope and id filter, even if a
 * different tenant holds that allow. A root membership can only match its own
 * tenant. Mixed keys keep the full sequence, including any global denies.
 */
function candidatesFor(
  policy: Policy,
  snapshot: ExpandedSnapshot,
  options: ListingFilter,
): readonly Candidates[] {
  const root = rootScope(scopeList(snapshot.scopes));
  const keys = new Set<string>();
  for (const entry of snapshot.grants) {
    if (entry.effect === "allow" && onInstance(entry, options)) {
      keys.add(entry.permission);
    }
  }
  const candidates: Candidates[] = [];
  for (const key of keys) {
    const permission = findPermission(policy.permissions, key);
    if (permission === undefined) {
      continue;
    }
    const all = grantsOf(snapshot, permission.key);
    const grants =
      options.scope === undefined && options.id === undefined
        ? all
        : all.filter((entry) => onInstance(entry, options));
    const partition =
      grants.length > 1 &&
      root !== undefined &&
      grants.every(
        (entry) => entry.scope === root && entry.membership?.scope === root,
      );
    candidates.push({
      permission,
      grants: partition ? groupTenantGrants(grants) : grants,
    });
  }
  return candidates;
}

/**
 * Only the last filter's grant index is retained, never a decision or a tenant
 * selection.
 */
export function permissionListing(
  policy: Policy,
  snapshot: ExpandedSnapshot,
): {
  readonly snapshot: ExpandedSnapshot;
  readonly list: (options?: GrantedPermissionsOptions) => readonly Permission[];
} {
  let last:
    | (ListingFilter & {
        readonly candidates: readonly Candidates[];
        readonly within: Within | undefined;
      })
    | undefined;
  return {
    snapshot,
    list({ scope, id, tenant } = {}): readonly Permission[] {
      if (last === undefined || scope !== last.scope || id !== last.id) {
        const filter = { scope, id };
        last = {
          ...filter,
          candidates: candidatesFor(policy, snapshot, filter),
          within: withinOf(policy, filter),
        };
      }
      const { candidates, within } = last;
      const subject = subjectFromSnapshot(snapshot, tenant);
      const listed: Permission[] = [];
      for (const { permission, grants } of candidates) {
        const entries =
          grants instanceof Map
            ? grants.get(subject.principal?.tenant)
            : grants;
        if (
          entries !== undefined &&
          grantsOutright(snapshot, subject, permission, within, entries)
        ) {
          listed.push(permission);
        }
      }
      return listed;
    },
  };
}

/**
 * `can()` never throws: an evaluation error means the permission is not
 * granted.
 */
function grantsOutright(
  snapshot: ExpandedSnapshot,
  subject: Subject,
  permission: Permission,
  within: Within | undefined,
  grants: readonly SnapshotGrant[],
): boolean {
  try {
    return (
      evaluateSnapshot(
        snapshot,
        subject,
        permission,
        undefined,
        within,
        {},
        true,
        grants,
      ).outcome === "granted"
    );
  } catch {
    return false;
  }
}

/**
 * `id` names an instance of `scope` when `scope` is a nested, non-managing
 * scope.
 */
function withinOf(policy: Policy, options: ListingFilter): Within | undefined {
  const scopes = scopeList(policy.scopes);
  const named = resolveScope(scopes, options.scope);
  return named !== undefined &&
    named !== rootScope(scopes) &&
    findScope(scopes, named)?.manages === undefined &&
    options.id !== undefined
    ? { scope: named, id: options.id }
    : undefined;
}
