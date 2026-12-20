import type { CustomGrant, CustomRoleLookup } from "./custom-roles.ts";
import type { GranteeMatch } from "./grantee.ts";
import type { Permission, ResourceNode } from "./permission-types.ts";
import type { Grant, Policy } from "./policy-types.ts";
import type { KeyHolding } from "./snapshot-requires.ts";
import type { SnapshotRequires } from "./snapshot-types.ts";
import type { CustomRole, Membership, Subject } from "./subject.ts";

import { hasConditionOp } from "../conditions/ast.ts";
import { compact } from "./compact.ts";
import { contactMayUse } from "./contact.ts";
import {
  customGrantsFor,
  customGrantsOfKey,
  customRoleNames,
  customRoleScope,
  holdsCustomRole,
  holdsGlobalCustomRole,
  isSharedCustomRole,
} from "./custom-roles.ts";
import { coversRequirements } from "./delegation.ts";
import { freezeDeep } from "./freeze.ts";
import { combineWhere, matchGrantee } from "./grantee-match.ts";
import { flattenGrantee } from "./grantee.ts";
import { idText } from "./ids.ts";
import { getResource, listPermissions } from "./permission-registry.ts";
import { declaredRoleNames, grantList } from "./policy.ts";
import { keyHolding, requirementFields } from "./requires-conditions.ts";
import { isPrincipalRelation } from "./resource-relations.ts";
import { expandRoleNames } from "./role-loading.ts";
import {
  customRoleOwnerOf,
  keepsPermission,
  scopeList,
  tenantOf,
} from "./scopes.ts";
import { placeRequirements } from "./snapshot-requires.ts";
import { narrowSupportSubject, supportForbidGrants } from "./support-tenant.ts";
import { nowSeconds } from "./tenancy.ts";

/** A grant the subject reaches, with the membership it holds it through. */
export type SnapshotGrantItem = {
  readonly grant: Grant;
  readonly membership?: Membership;
  readonly requires?: SnapshotRequires;
};

/**
 * A grant on a relation with a `period` is decided on the server, where the
 * clock is.
 */
export function periodBound(policy: Policy, grant: Grant): boolean {
  const relations = policy.resources.get(grant.permission.resource)?.relations;
  return flattenGrantee(grant.to).some((item) => {
    if (item.kind !== "relation") {
      return false;
    }
    const spec = relations?.[item.relation];
    return isPrincipalRelation(spec) && spec.period !== undefined;
  });
}

export function includePrefixes(
  include:
    | readonly (Permission | { readonly [key: string]: unknown })[]
    | undefined,
): readonly string[] | undefined {
  if (include === undefined) {
    return undefined;
  }
  return include.map((item) => {
    if ("key" in item && typeof item.key === "string") {
      return item.key;
    }
    // SAFETY: include takes leaves or resource nodes, the shapes listPermissions walks.
    const leaves = listPermissions(item as never);
    const first = leaves[0];
    if (first === undefined) {
      return "";
    }
    const parts = first.key.split(".");
    parts.pop();
    return parts.join(".");
  });
}

/**
 * The grant with its grantee's row condition. A graph relation needs the
 * `RelationSource`, which snapshots and `where()` do not carry, so the grant
 * becomes server-only (`portable: false`) there.
 */
function graphAware(grant: Grant, where: Grant["where"]): Grant {
  const combined = combineWhere(grant.where, where);
  const graph = hasConditionOp(combined, "related");
  // A grant read at a row's instant compares each row with its own edge rows, so it stays server-side.
  const serverOnly = flattenGrantee(grant.to).some(
    (item) =>
      item.kind === "inherit" ||
      (item.kind === "relation" && item.at !== undefined),
  );
  return freezeDeep(
    compact({
      ...grant,
      where: combined,
      portable: graph ? false : grant.portable,
      graph:
        graph && grant.portable && !serverOnly ? (true as const) : undefined,
    }),
  );
}

/**
 * `where()` keeps a grant that is server-only because it reads the graph: its
 * `related` nodes compile to subqueries given relation mappings.
 */
export function whereGrant(grant: Grant): Grant {
  return grant.graph === true
    ? freezeDeep({ ...grant, portable: true })
    : grant;
}

/**
 * Every grant the subject may reach, once per membership that holds all of its
 * scoped roles, so a client can check that membership's tenant, team or
 * resource. A scoped role held only globally reaches nothing. `only` keeps the
 * grants of one permission key: the items the full list holds for that key, in
 * the same order. Its `lookup` is the index `customGrants` came from.
 */
export function collectSnapshotGrants(
  policy: Policy,
  subject: Subject,
  customRoles: readonly CustomRole[],
  now: number = nowSeconds(),
  customGrants: readonly CustomGrant[] = customGrantsFor(policy, customRoles),
  mode: "held" | "not-entitled" = "held",
  only?: { readonly key: string; readonly lookup: CustomRoleLookup },
  holding: (key: string) => KeyHolding = (key) =>
    keyHolding(policy, subject, key, now, customRoles, customGrants),
): readonly SnapshotGrantItem[] {
  const skip = (grant: Grant, match: GranteeMatch): boolean =>
    mode === "held"
      ? !match.matched
      : match.matched ||
        match.reason !== "not-entitled" ||
        grant.effect !== "allow";
  const scopes = scopeList(policy.scopes);
  const narrowed = narrowSupportSubject(subject, scopes);
  const declared = declaredRoleNames(policy);
  const names = only?.lookup ?? customRoleNames(customRoles);
  const global = expandRoleNames(
    narrowed.principal?.roles ?? [],
    declared,
    customRoles,
    narrowed.principal?.tenant,
    names,
  );
  const held = (narrowed.principal?.memberships ?? []).map((membership) => ({
    membership,
    roles: new Set(
      expandRoleNames(
        membership.roles,
        declared,
        customRoles,
        customRoleOwnerOf(membership, scopes),
        names,
      ).roles,
    ),
  }));
  // The first scoped role narrows the search, not the checks on each membership.
  const byRole = new Map<string, typeof held>();
  const holdingRole = (name: string): typeof held => {
    let matching = byRole.get(name);
    if (matching === undefined) {
      matching = held.filter((entry) => entry.roles.has(name));
      byRole.set(name, matching);
    }
    return matching;
  };
  // No cascade: a scoped role counts only on a membership of its own scope.
  const holds = (
    entry: (typeof held)[number],
    item: { readonly role: string; readonly scope: Grant["scope"] },
  ): boolean =>
    entry.roles.has(item.role) &&
    (typeof item.scope === "string"
      ? entry.membership.scope === item.scope
      : entry.membership.on !== undefined);
  // The requirement goes last in `where`, so the snapshot writes it as a `requires` table and places it back.
  const withRequirement = (
    grant: Grant,
    where: Grant["where"],
    resource: ResourceNode | undefined,
  ): Omit<SnapshotGrantItem, "membership"> => {
    const merged = graphAware(grant, where);
    if (grant.requires === undefined || grant.effect !== "allow") {
      return { grant: merged };
    }
    const fields = requirementFields(resource, scopes);
    const requirement = placeRequirements(grant.requires, fields, holding);
    return {
      grant:
        requirement === undefined
          ? merged
          : freezeDeep({
              ...merged,
              where: combineWhere(merged.where, requirement) ?? requirement,
            }),
      requires: { keys: grant.requires, fields },
    };
  };
  const out: SnapshotGrantItem[] = [];
  for (const grant of only === undefined
    ? grantList(policy)
    : (policy.index.grantsByKey.get(only.key) ?? [])) {
    if (!contactMayUse(policy, subject, grant)) {
      continue;
    }
    if (
      mode === "held" &&
      !coversRequirements(
        policy.permissions,
        grant.requires,
        subject.delegation,
      )
    ) {
      continue;
    }
    const resource = getResource(policy.permissions, grant.permission.resource);
    const allItems = flattenGrantee(grant.to);
    const planItems = allItems.filter((item) => item.kind === "plan");
    if (mode === "not-entitled" && planItems.length === 0) {
      continue;
    }
    const roleItems = allItems.filter((item) => item.kind === "role");
    const scoped = roleItems.filter((item) => item.scope !== "global");
    if (roleItems.length > 0 && subject.principal === null) {
      continue;
    }
    const globalOk = roleItems.every(
      (item) => item.scope !== "global" || global.roles.includes(item.role),
    );
    if (!globalOk) {
      continue;
    }
    const first = scoped[0];
    const pool = first === undefined ? undefined : holdingRole(first.role);
    if (pool?.length === 0) {
      continue;
    }
    // When a grant combines scoped roles with plan(), evaluate plan() per membership's tenant
    // so multi-tenant snapshots and grantedKeySets() honour each tenant's own plans.
    const deferPlans = planItems.length > 0 && scoped.length > 0;
    const nonPlan = deferPlans
      ? allItems.filter((item) => item.kind !== "plan")
      : grant.to;
    const match = matchGrantee(
      nonPlan,
      subject,
      now,
      resource,
      scopes,
      policy.resources,
    );
    if (deferPlans ? !match.matched : skip(grant, match)) {
      continue;
    }
    const merged = withRequirement(grant, match.where, resource);
    if (pool === undefined) {
      out.push(merged);
      continue;
    }
    for (const entry of pool) {
      if (
        !keepsPermission(entry.membership, grant.permission.key) ||
        !scoped.every((item) => item.kind === "role" && holds(entry, item))
      ) {
        continue;
      }
      if (planItems.length > 0 && subject.principal !== null) {
        const entryTenant = tenantOf(entry.membership, scopes);
        const tenantSubject: Subject = {
          ...subject,
          principal:
            entryTenant === undefined
              ? subject.principal
              : { ...subject.principal, tenant: entryTenant },
        };
        const planMatch = matchGrantee(
          planItems,
          tenantSubject,
          now,
          resource,
          scopes,
          policy.resources,
        );
        if (skip(grant, planMatch)) {
          continue;
        }
      }
      out.push({ ...merged, membership: entry.membership });
    }
  }
  // Memberships by scope and tenant, so a role looks at its tenant's memberships, not all of them.
  const byScope = new Map<string, typeof held>();
  const byScopeTenant = new Map<string, typeof held>();
  const add = (
    index: Map<string, typeof held>,
    key: string,
    entry: (typeof held)[number],
  ): void => {
    const list = index.get(key) ?? [];
    list.push(entry);
    index.set(key, list);
  };
  for (const entry of held) {
    const owner = idText(customRoleOwnerOf(entry.membership, scopes)) ?? "";
    add(byScope, entry.membership.scope ?? "", entry);
    add(byScopeTenant, `${entry.membership.scope ?? ""}\0${owner}`, entry);
  }
  const holdersByRole = new Map<CustomRole, typeof held>();
  const holdersOf = (role: CustomRole): typeof held => {
    const known = holdersByRole.get(role);
    if (known !== undefined) {
      return known;
    }
    const scope = customRoleScope(role, scopes);
    const pool =
      scope === undefined
        ? []
        : ((isSharedCustomRole(role)
            ? byScope.get(scope)
            : byScopeTenant.get(
                `${scope}\0${idText(role.tenant) ?? "\u0001"}`,
              )) ?? []);
    const made = pool.filter((entry) =>
      holdsCustomRole(entry.membership, role, scopes),
    );
    holdersByRole.set(role, made);
    return made;
  };
  for (const { grant, role } of only === undefined
    ? customGrants
    : customGrantsOfKey(only.lookup, only.key)) {
    if (!contactMayUse(policy, subject, grant)) {
      continue;
    }
    const globalHeld = holdsGlobalCustomRole(narrowed.principal?.roles, role);
    const holders = holdersOf(role).filter((entry) =>
      keepsPermission(entry.membership, grant.permission.key),
    );
    if (holders.length === 0 && !globalHeld) {
      continue;
    }
    const resource = getResource(policy.permissions, grant.permission.resource);
    const match = matchGrantee(
      grant.to,
      subject,
      now,
      resource,
      scopes,
      policy.resources,
    );
    if (skip(grant, match)) {
      continue;
    }
    const merged = withRequirement(grant, match.where, resource);
    if (globalHeld) {
      out.push(merged);
    }
    for (const entry of holders) {
      out.push({ ...merged, membership: entry.membership });
    }
  }
  if (mode === "held") {
    for (const grant of supportForbidGrants(policy, narrowed.actor)) {
      if (only === undefined || grant.permission.key === only.key) {
        out.push({ grant });
      }
    }
  }
  const fresh = policy.fresh ?? [];
  if (mode === "held" && subject.stale === true && fresh.length > 0) {
    return out.filter(
      ({ grant }) =>
        grant.effect === "deny" || !fresh.includes(grant.permission.key),
    );
  }
  return out;
}
