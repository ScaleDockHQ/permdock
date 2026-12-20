import type { CustomGrant, CustomRoleLookup } from "./custom-roles.ts";
import type { Permission } from "./permission-types.ts";
import type { Grant, Policy } from "./policy-types.ts";
import type { KeyHolding } from "./snapshot-requires.ts";
import type {
  ExpandedSnapshot,
  SnapshotAssignable,
  SnapshotTenants,
} from "./snapshot-types.ts";
import type { CustomRole, Subject } from "./subject.ts";

import { assignableIn } from "./assignable.ts";
import { compact } from "./compact.ts";
import {
  customGrantsFor,
  isGlobalCustomRole,
  isSharedCustomRole,
  tenantCustomRoles,
} from "./custom-roles.ts";
import {
  delegatedPermissions,
  interactiveOnlyRefuses,
  readOnlyActorRefuses,
} from "./delegation.ts";
import { freezeDeep } from "./freeze.ts";
import { heldRoleNames } from "./held-roles.ts";
import { getResource } from "./permission-registry.ts";
import { keyHolding } from "./requires-conditions.ts";
import { audiencesOf } from "./role-rank.ts";
import { scopeList, tenantOf } from "./scopes.ts";
import {
  collectSnapshotGrants,
  includePrefixes,
  periodBound,
} from "./snapshot-grants.ts";
import { buildSnapshot } from "./snapshot.ts";
import { nowSeconds, partitionsOf, scopeField } from "./tenancy.ts";
import { typeLevelOf } from "./type-level.ts";

export type SnapshotInclude = readonly (
  | Permission
  | { readonly [key: string]: unknown }
)[];

/**
 * Narrows `customRoles` to the definitions `subject` names on its principal or
 * memberships, keeping both shared and tenant definitions for held names so
 * shared-shadows-tenant precedence stays intact.
 */
function heldCustomRoles(
  policy: Policy,
  subject: Subject,
  customRoles: readonly CustomRole[],
): readonly CustomRole[] {
  if (customRoles.length === 0) {
    return customRoles;
  }
  const principal = subject.principal;
  if (principal === null) {
    return [];
  }
  const globalNames = new Set(principal.roles);
  const scopes = scopeList(policy.scopes);
  const byTenant = new Map<string, Set<string>>();
  const anyTenantNames = new Set<string>();
  for (const membership of principal.memberships ?? []) {
    const tenant = tenantOf(membership, scopes);
    if (tenant === undefined) {
      continue;
    }
    let names = byTenant.get(tenant);
    if (names === undefined) {
      names = new Set();
      byTenant.set(tenant, names);
    }
    for (const role of membership.roles) {
      names.add(role);
      anyTenantNames.add(role);
    }
  }
  return customRoles.filter((role) => {
    if (isGlobalCustomRole(role)) {
      return globalNames.has(role.name);
    }
    if (isSharedCustomRole(role)) {
      return anyTenantNames.has(role.name);
    }
    return (
      role.tenant !== undefined &&
      byTenant.get(role.tenant)?.has(role.name) === true
    );
  });
}

function indexAssignableCustomRoles(
  policy: Policy,
  customRoles: readonly CustomRole[],
): (tenant: string) => readonly CustomRole[] {
  if (customRoles.length === 0) {
    return () => customRoles;
  }
  const shared: CustomRole[] = [];
  const byTenant = new Map<string, CustomRole[]>();
  for (const role of tenantCustomRoles(policy, customRoles)) {
    if (isSharedCustomRole(role)) {
      shared.push(role);
      continue;
    }
    if (role.tenant === undefined) {
      continue;
    }
    let list = byTenant.get(role.tenant);
    if (list === undefined) {
      list = [];
      byTenant.set(role.tenant, list);
    }
    list.push(role);
  }
  return (tenant: string): readonly CustomRole[] => {
    const own = byTenant.get(tenant);
    if (own === undefined) {
      return shared;
    }
    return shared.length === 0 ? own : [...shared, ...own];
  };
}

/**
 * The one path from a resolved subject to a `Snapshot`; pure apart from the
 * default clock.
 */
export function snapshotOf(
  policy: Policy,
  subject: Subject,
  options: {
    readonly customRoles: readonly CustomRole[];
    readonly customGrants?: readonly CustomGrant[];
    /** Role names `CustomRoleSource.assignable` returned, per tenant. */
    readonly assignable?: ReadonlyMap<string, readonly string[]>;
    readonly include?: SnapshotInclude;
    readonly tenants?: SnapshotTenants;
    readonly omitAssignable?: boolean;
    readonly maxGrantsPerTenant?: number;
    /** Skips the type-level table, which evaluates every held permission. */
    readonly omitTypeLevel?: boolean;
    readonly simulated?: boolean;
    readonly now?: number;
    /**
     * Collects the grants of one permission key only; `lookup` indexes
     * `customRoles`.
     */
    readonly only?: { readonly key: string; readonly lookup: CustomRoleLookup };
  },
): ExpandedSnapshot {
  const now = options.now ?? nowSeconds();
  const relevantCustomRoles =
    options.customGrants === undefined
      ? heldCustomRoles(policy, subject, options.customRoles)
      : options.customRoles;
  const customGrants =
    options.customGrants ?? customGrantsFor(policy, relevantCustomRoles);
  const assignableRolesFor =
    options.omitAssignable === true
      ? undefined
      : indexAssignableCustomRoles(policy, options.customRoles);
  const roles = heldRoleNames(
    policy,
    subject,
    subject.principal?.tenant,
    undefined,
    now,
  );
  const audiences = audiencesOf(policy, roles);
  const delegated = delegatedPermissions(
    policy.delegations,
    subject,
    new Set(roles),
    now,
  );
  // Both the inline conditions and the wire table use the same subject and instant.
  const holdings = new Map<string, KeyHolding>();
  const holding = (key: string): KeyHolding => {
    let held = holdings.get(key);
    if (held === undefined) {
      held = keyHolding(
        policy,
        subject,
        key,
        now,
        relevantCustomRoles,
        customGrants,
      );
      holdings.set(key, held);
    }
    return held;
  };
  // A grant held through many memberships is one object: its grantee is read once.
  const periodBounds = new Map<Grant, boolean>();
  const isPeriodBound = (grant: Grant): boolean => {
    let bound = periodBounds.get(grant);
    if (bound === undefined) {
      bound = periodBound(policy, grant);
      periodBounds.set(grant, bound);
    }
    return bound;
  };
  const built = buildSnapshot(
    compact<Parameters<typeof buildSnapshot>[0]>({
      subject,
      roles,
      audiences: audiences.length === 0 ? undefined : audiences,
      notEntitled: collectSnapshotGrants(
        policy,
        subject,
        relevantCustomRoles,
        now,
        customGrants,
        "not-entitled",
        options.only,
        holding,
      ),
      grants: collectSnapshotGrants(
        policy,
        subject,
        relevantCustomRoles,
        now,
        customGrants,
        "held",
        options.only,
        holding,
      )
        // `delegated` already narrows a read-only actor; without it the client has no actor to check.
        .filter(
          (item) =>
            item.grant.effect === "deny" ||
            ((delegated !== undefined ||
              !readOnlyActorRefuses(subject.actor, item.grant.permission)) &&
              !interactiveOnlyRefuses(subject, item.grant.permission)),
        )
        .map((item) =>
          isPeriodBound(item.grant)
            ? Object.assign({}, item, {
                grant: freezeDeep({ ...item.grant, portable: false }),
              })
            : item,
        ),
      holding,
      include: includePrefixes(options.include),
      tenants: options.tenants,
      maxGrantsPerTenant: options.maxGrantsPerTenant,
      simulated: options.simulated,
      now: Math.floor(now),
      vocabulary: policy.vocabulary,
      scopes: snapshotScopes(policy),
      idOf: (name: string) => getResource(policy.permissions, name)?.id,
      selfOf: (name: string) =>
        getResource(policy.permissions, name)?.self === true,
      delegated,
      assignable:
        options.omitAssignable === true
          ? undefined
          : (tenant: string): SnapshotAssignable => {
              const found = assignableIn(
                policy,
                subject,
                assignableRolesFor?.(tenant) ?? options.customRoles,
                customGrants,
                tenant,
                options.assignable?.get(tenant),
                now,
              );
              return compact<SnapshotAssignable>({
                tenant,
                roles: found.roles.map((leaf) => leaf.key),
                permissions: found.permissions,
                levels:
                  Object.keys(found.levels).length === 0
                    ? undefined
                    : found.levels,
              });
            },
    }),
  );
  const typeLevel =
    options.omitTypeLevel === true ? undefined : typeLevelOf(policy, built);
  return typeLevel === undefined ? built : freezeDeep({ ...built, typeLevel });
}

/**
 * The policy's scopes as snapshots and `permdock cloud push` carry them, with
 * the resources each partitions.
 */
export function snapshotScopes(policy: Policy): ExpandedSnapshot["scopes"] {
  if (policy.scopes.length === 0) {
    return undefined;
  }
  const resources = [...policy.resources.values()];
  return policy.scopes.map((scope) => {
    const nodes = resources.filter((node) =>
      partitionsOf(node, policy.scopes).includes(scope.name),
    );
    const partitioned = nodes.map((node) => node.name);
    const fields = Object.fromEntries(
      nodes.flatMap((node) => {
        const field = scopeField(node, scope.name, policy.scopes);
        return field === undefined || field === scope.key
          ? []
          : [[node.name, field] as const];
      }),
    );
    return compact<NonNullable<ExpandedSnapshot["scopes"]>[number]>({
      name: scope.name,
      key: scope.key ?? "",
      within: scope.within,
      resources: partitioned.length === 0 ? undefined : partitioned,
      fields: Object.keys(fields).length === 0 ? undefined : fields,
    });
  });
}
