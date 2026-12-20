import type {
  CustomRecordMemo,
  Policy,
  PolicyVocabulary,
} from "./policy-types.ts";
import type { QualifierCheck } from "./qualifiers.ts";
import type {
  CustomRoleRecord,
  ExpandedSnapshot,
  SnapshotCustom,
} from "./snapshot-types.ts";
import type { CustomRole, Membership, Principal } from "./subject.ts";

import { canonicalJson } from "./canonical-json.ts";
import {
  PROBE,
  canonOf,
  probeGroup,
  probeSnapshot,
  sameList,
} from "./client-bundle.ts";
import {
  customRoleOf,
  isGlobalCustomRole,
  isSharedCustomRole,
  tenantCustomRoles,
} from "./custom-roles.ts";
import { freezeDeep } from "./freeze.ts";
import { markQualifiers } from "./qualifiers.ts";
import { resolveScope, scopeList, tenantOf } from "./scopes.ts";
import { sha256Digest } from "./sha256.ts";

/** The membership a holder of a tenant role has: on its scope, in `tenant`. */
function membershipFor(
  policy: Policy,
  role: CustomRole,
  tenant: string,
): Membership | undefined {
  const scopes = scopeList(policy.scopes);
  const root = scopes[0];
  const scope =
    root === undefined
      ? undefined
      : resolveScope(scopes, role.scope ?? root.name);
  if (root === undefined || scope === undefined) {
    return undefined;
  }
  const within: Record<string, string> = {};
  let parent = scopes.find((item) => item.name === scope)?.within;
  while (parent !== undefined) {
    within[parent] = parent === root.name ? tenant : PROBE;
    const name: string = parent;
    parent = scopes.find((item) => item.name === name)?.within;
  }
  return {
    scope,
    id: scope === root.name ? tenant : PROBE,
    ...(Object.keys(within).length === 0 ? {} : { within }),
    roles: [role.name],
  };
}

type ProbedRole = {
  readonly canon: readonly string[];
  readonly entry: CustomRoleRecord["roles"][string];
};

function probeRole(
  policy: Policy,
  role: CustomRole,
  tenant: string | null,
): ProbedRole | undefined {
  // A role pinned to one instance, or to one team, depends on an id the record cannot hold.
  if (role.id !== undefined || role.team !== undefined) {
    return undefined;
  }
  const membership =
    tenant === null ? undefined : membershipFor(policy, role, tenant);
  if (tenant !== null && membership === undefined) {
    return undefined;
  }
  const principal: Principal = {
    id: PROBE,
    roles: membership === undefined ? [role.name] : [],
    ...(membership === undefined ? {} : { memberships: [membership] }),
  };
  // Custom roles compose declared roles only, never other custom roles, so probing
  // with `[role]` produces the identical snapshot without resolving unrelated roles.
  const snapshot = probeSnapshot(policy, principal, [role]);
  const group = probeGroup(snapshot, (grant) => grant.role === role.name);
  if (group === undefined) {
    return undefined;
  }
  return {
    canon: group.canon,
    entry: {
      digest: sha256Digest(canonicalJson(group.canon)),
      grants: group.terms,
    },
  };
}

function build(
  policy: Policy,
  customRoles: readonly CustomRole[],
  tenant: string | null,
): CustomRecordMemo {
  const roles: Record<string, CustomRoleRecord["roles"][string]> = {};
  const expected = new Map<string, readonly string[]>();
  const candidates =
    tenant === null
      ? customRoles.filter(isGlobalCustomRole)
      : tenantCustomRoles(policy, customRoles).filter((role) =>
          customRoleOf(role, tenant),
        );
  for (const role of candidates.toSorted((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  )) {
    const probed = probeRole(policy, role, tenant);
    if (probed === undefined) {
      continue;
    }
    expected.set(role.name, probed.canon);
    roles[role.name] = probed.entry;
  }
  return { record: freezeDeep({ v: 1 as const, tenant, roles }), expected };
}

function recordedFor(
  policy: Policy,
  customRoles: readonly CustomRole[],
  tenant: string | null,
): CustomRecordMemo {
  let byTenant = policy.index.customRecords.get(customRoles);
  if (byTenant === undefined) {
    byTenant = new Map();
    policy.index.customRecords.set(customRoles, byTenant);
  }
  let recorded = byTenant.get(tenant);
  if (recorded === undefined) {
    recorded = build(policy, customRoles, tenant);
    byTenant.set(tenant, recorded);
  }
  return recorded;
}

/**
 * The grants of the custom roles `tenant` holds (its own and the shared ones),
 * or of the platform's global custom roles for `null`. Pass the record to
 * `fromSnapshot` and the client store next to a snapshot `snapshotFor` wrote
 * with `customRoles`; the snapshot names the roles and the record supplies what
 * they grant. Cache it with the custom roles, once per tenant and version. Pure
 * and deterministic for one policy and one list of roles.
 */
export function customRoleRecord<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  customRoles: readonly CustomRole[],
  tenant: string | null,
  options: { readonly qualifiers?: QualifierCheck } = {},
): CustomRoleRecord {
  // SAFETY: the generics only type the caller's side; the record reads the erased policy.
  const erased = policy as unknown as Policy;
  return recordedFor(
    erased,
    markQualifiers(erased, customRoles, options.qualifiers),
    tenant,
  ).record;
}

type RoleIndex = {
  readonly global: ReadonlyMap<string, CustomRole>;
  readonly shared: ReadonlyMap<string, CustomRole>;
  readonly byTenant: ReadonlyMap<string, ReadonlyMap<string, CustomRole>>;
};

function indexCustomRoles(
  policy: Policy,
  customRoles: readonly CustomRole[],
): RoleIndex {
  const global = new Map<string, CustomRole>();
  for (const role of customRoles) {
    if (
      isGlobalCustomRole(role) &&
      role.id === undefined &&
      role.team === undefined
    ) {
      global.set(role.name, role);
    }
  }
  const shared = new Map<string, CustomRole>();
  const byTenant = new Map<string, Map<string, CustomRole>>();
  for (const role of tenantCustomRoles(policy, customRoles)) {
    if (role.id !== undefined || role.team !== undefined) {
      continue;
    }
    if (isSharedCustomRole(role)) {
      shared.set(role.name, role);
      continue;
    }
    if (role.tenant === undefined) {
      continue;
    }
    let roles = byTenant.get(role.tenant);
    if (roles === undefined) {
      roles = new Map();
      byTenant.set(role.tenant, roles);
    }
    roles.set(role.name, role);
  }
  return { global, shared, byTenant };
}

/**
 * `expanded` without the grants of custom roles the tenant records reproduce
 * exactly, and the `custom` entry that names them. A group that differs from
 * its record in any term stays inline, so a client never rebuilds a rule.
 */
export function withoutCustomGrants(
  policy: Policy,
  expanded: ExpandedSnapshot,
  customRoles: readonly CustomRole[],
): {
  readonly snapshot: ExpandedSnapshot;
  readonly custom: SnapshotCustom | undefined;
} {
  if (customRoles.length === 0) {
    return { snapshot: expanded, custom: undefined };
  }
  const scopes = scopeList(policy.scopes);
  const memberships = expanded.subject.principal?.memberships ?? [];
  const memberAt = new Map<string, number>();
  for (const [at, membership] of memberships.entries()) {
    const key = canonicalJson(membership);
    if (!memberAt.has(key)) {
      memberAt.set(key, at);
    }
  }
  const cachedByTenant = policy.index.customRecords.get(customRoles);
  let roleIndex: RoleIndex | undefined;
  const probedCache = new Map<string, ProbedRole | null>();
  const lookupProbed = (
    tenant: string | null,
    roleName: string,
  ): ProbedRole | undefined => {
    const memo = cachedByTenant?.get(tenant);
    if (memo !== undefined) {
      const want = memo.expected.get(roleName);
      const entry = memo.record.roles[roleName];
      return want !== undefined && entry !== undefined
        ? { canon: want, entry }
        : undefined;
    }
    const cacheKey = `${tenant ?? ""}\u0000${roleName}`;
    const hit = probedCache.get(cacheKey);
    if (hit !== undefined) {
      return hit ?? undefined;
    }
    roleIndex ??= indexCustomRoles(policy, customRoles);
    const role =
      tenant === null
        ? roleIndex.global.get(roleName)
        : (roleIndex.shared.get(roleName) ??
          roleIndex.byTenant.get(tenant)?.get(roleName));
    const probed =
      role === undefined ? undefined : probeRole(policy, role, tenant);
    probedCache.set(cacheKey, probed ?? null);
    return probed;
  };
  const groups = new Map<
    string,
    {
      role: string;
      tenant: string | null;
      member: number | null;
      at: number[];
      canon: string[];
    }
  >();
  for (const [at, grant] of expanded.grants.entries()) {
    const role = grant.role;
    if (role === null) {
      continue;
    }
    const tenant =
      grant.membership === undefined
        ? null
        : (tenantOf(grant.membership, scopes) ?? null);
    const member =
      grant.membership === undefined
        ? null
        : (memberAt.get(canonicalJson(grant.membership)) ?? null);
    if (
      grant.membership !== undefined &&
      (member === null || tenant === null)
    ) {
      continue;
    }
    if (lookupProbed(tenant, role) === undefined) {
      continue;
    }
    const id = `${role}\u0000${String(member)}`;
    const group = groups.get(id) ?? { role, tenant, member, at: [], canon: [] };
    group.at.push(at);
    group.canon.push(canonOf(grant, expanded));
    groups.set(id, group);
  }
  const removed = new Set<number>();
  const held: [string, number | null, string][] = [];
  for (const group of groups.values()) {
    const probed = lookupProbed(group.tenant, group.role);
    if (probed === undefined || !sameList(group.canon, probed.canon)) {
      continue;
    }
    for (const at of group.at) {
      removed.add(at);
    }
    held.push([group.role, group.member, probed.entry.digest]);
  }
  if (held.length === 0) {
    return { snapshot: expanded, custom: undefined };
  }
  return {
    snapshot: {
      ...expanded,
      grants: expanded.grants.filter((_, at) => !removed.has(at)),
    },
    custom: { held },
  };
}
