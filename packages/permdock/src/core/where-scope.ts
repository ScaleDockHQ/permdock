import type { Condition, ConditionValue } from "../conditions/ast.ts";
import type { WhereResult } from "./permdock.ts";
import type { ResourceNode } from "./permission-types.ts";
import type { Scope } from "./scopes.ts";
import type { SnapshotGrant } from "./snapshot-types.ts";
import type { Membership, Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";

import { bindConditionRefs } from "../conditions/bind.ts";
import { sole } from "./compact.ts";
import { freezeCopy, freezeDeep } from "./freeze.ts";
import { resourceRoleCondition } from "./grantee-conditions.ts";
import { findScope, scopeChain, scopeIdOf } from "./scopes.ts";
import {
  activeFor,
  inWithin,
  isMembershipExpired,
  membershipField,
} from "./tenancy.ts";
import { isActive, readWireValidity } from "./validity.ts";

const ALWAYS: Condition = freezeDeep({ op: "eq", field: "_", value: true });

export type WhereScope = {
  readonly resource: string;
  /** The policy's resource graph; a snapshot carries none. */
  readonly resources?: ReadonlyMap<string, ResourceNode>;
  /**
   * A `RelationSource` decides in process, so resource roles walk self-parents
   * here too.
   */
  readonly graph?: boolean;
  readonly scopes: readonly Scope[];
  /** Whether `resource`'s rows are partitioned by the scope's key. */
  readonly partitioned: (scope: string, key: string) => boolean;
  /**
   * The field of `resource` holding the scope's id, where it is not the scope's
   * key.
   */
  readonly fieldOf: (scope: string) => string | undefined;
  readonly tenant: string | undefined;
  readonly within: Within | undefined;
  readonly now: number;
  readonly subject: Subject;
};

function eq(field: string, value: string | undefined): Condition {
  return value === undefined
    ? { op: "or", conditions: [] }
    : { op: "eq", field, value };
}

/**
 * One equality per partitioning scope key on the membership's chain, outermost
 * first.
 */
function namedFilters(
  membership: Membership,
  scope: WhereScope,
): Condition[] | null {
  if (
    findScope(scope.scopes, membership.scope ?? "") === undefined ||
    !inWithin(membership, scope.scopes, scope.within) ||
    !activeFor(membership, scope.scopes, scope.tenant) ||
    membership.scope === undefined
  ) {
    return null;
  }
  const filters: Condition[] = [];
  for (const name of scopeChain(scope.scopes, membership.scope).toReversed()) {
    const key = scope.fieldOf(name);
    if (key !== undefined && scope.partitioned(name, key)) {
      filters.push(eq(key, scopeIdOf(membership, name)));
    }
  }
  return filters;
}

/** `namedFilters` by membership, for the grants of one `collect`. */
type NamedFilters = Map<Membership, readonly Condition[] | null>;

/**
 * The row filters a grant's membership implies, or `null` when the grant
 * reaches no row in this scope (another tenant, no active tenant, expired).
 */
function scopeFilters(
  grant: SnapshotGrant,
  scope: WhereScope,
  named: NamedFilters,
): readonly Condition[] | null {
  if (grant.scope === undefined) {
    return [];
  }
  const membership = grant.membership;
  if (membership === undefined || isMembershipExpired(membership, scope.now)) {
    return null;
  }
  if (typeof grant.scope === "string") {
    if (membership.scope !== grant.scope) {
      return null;
    }
    let filters = named.get(membership);
    if (filters === undefined) {
      filters = namedFilters(membership, scope);
      named.set(membership, filters);
    }
    return filters;
  }
  const on = membership.on;
  if (on === undefined) {
    return null;
  }
  // As `matchScopedMembership`; without the graph only the row's own id.
  if (scope.resources === undefined) {
    return on.resource === grant.scope.resource &&
      on.resource === scope.resource
      ? [eq("id", on.id)]
      : null;
  }
  const roleResource = scope.resources.get(grant.scope.resource);
  if (
    on.resource !== grant.scope.resource &&
    membershipField(roleResource, on.resource, scope.resources) === undefined
  ) {
    return null;
  }
  const walked =
    scope.graph === true
      ? resourceRoleCondition(
          scope.resources.get(scope.resource),
          on.resource,
          [on.id],
          scope.resources,
        )
      : undefined;
  if (walked !== undefined) {
    return [walked];
  }
  const field = membershipField(
    scope.resources.get(scope.resource),
    on.resource,
    scope.resources,
  );
  return field === undefined ? null : [eq(field, on.id)];
}

function all(conditions: readonly Condition[]): Condition {
  if (conditions.length === 0) {
    return ALWAYS;
  }
  return sole(conditions) ?? { op: "and", conditions: [...conditions] };
}

function scopedCondition(
  grant: SnapshotGrant,
  scope: WhereScope,
  named: NamedFilters,
): Condition | null | "always" {
  const filters = scopeFilters(grant, scope, named);
  if (filters === null) {
    return null;
  }
  const parts = grant.where === undefined ? filters : [...filters, grant.where];
  return parts.length === 0 ? "always" : all(parts);
}

/** Whether an unconditional `deny` removes every row `allow` could reach. */
function covers(
  deny: SnapshotGrant,
  allow: SnapshotGrant,
  scopes: readonly Scope[],
): boolean {
  if (deny.where !== undefined) {
    return false;
  }
  const denied = deny.membership;
  if (deny.scope === undefined || denied === undefined) {
    return deny.scope === undefined;
  }
  const allowed = allow.membership;
  if (allowed === undefined) {
    return false;
  }
  if (typeof deny.scope === "object") {
    return (
      typeof allow.scope === "object" &&
      denied.on?.resource === allowed.on?.resource &&
      denied.on?.id === allowed.on?.id
    );
  }
  if (typeof allow.scope !== "string" || allowed.scope === undefined) {
    return false;
  }
  // The deny's instance contains the allow's: same ids along the deny's chain.
  const chain = scopeChain(scopes, deny.scope);
  return (
    scopeChain(scopes, allowed.scope).includes(deny.scope) &&
    chain.every((name) => scopeIdOf(allowed, name) === scopeIdOf(denied, name))
  );
}

/**
 * The portable filter for one permission's grants: allows OR together, each
 * narrowed to its membership's tenant, team or resource; any applicable
 * portable deny is subtracted, and an unconditional one empties the result.
 */
function collect(
  grants: readonly SnapshotGrant[],
  scope: WhereScope,
): Omit<WhereResult, "subject"> {
  const none: WhereResult["condition"] = { op: "or", conditions: [] };
  const partial = grants.some((grant) => grant.portable === false);
  const named: NamedFilters = new Map();
  const denies: {
    readonly grant: SnapshotGrant;
    readonly condition: Condition;
  }[] = [];
  for (const grant of grants) {
    if (
      grant.effect !== "deny" ||
      grant.portable === false ||
      !isActive(readWireValidity(grant.validity, "deny"), scope.now)
    ) {
      continue;
    }
    const condition = scopedCondition(grant, scope, named);
    if (condition === "always") {
      return { condition: none, partial };
    }
    if (condition !== null) {
      denies.push({ grant, condition });
    }
  }
  const bases: Condition[] = [];
  let unrestricted = false;
  for (const grant of grants) {
    if (
      grant.effect !== "allow" ||
      grant.portable === false ||
      !isActive(readWireValidity(grant.validity), scope.now)
    ) {
      continue;
    }
    const condition = scopedCondition(grant, scope, named);
    if (
      condition === null ||
      denies.some((deny) => covers(deny.grant, grant, scope.scopes))
    ) {
      continue;
    }
    if (condition === "always") {
      unrestricted = true;
    } else {
      bases.push(condition);
    }
  }
  if (!unrestricted && bases.length === 0) {
    return { condition: none, partial };
  }
  // Every deny applies to every allow, so each is subtracted once from the union.
  const allowed = unrestricted ? [] : [foldAlternatives(bases)];
  const subtracted = denies.map((deny): Condition => ({
    op: "not",
    condition: deny.condition,
  }));
  return { condition: all([...allowed, ...subtracted]), partial };
}

/**
 * The union of `conditions`: equal alternatives once, and `eq` alternatives on
 * one field as a single `in`, so a subject with many memberships filters on
 * `tenant_id in (…)` and not on one `or` branch per membership.
 */
function foldAlternatives(conditions: readonly Condition[]): Condition {
  const folded: Condition[] = [];
  const seen = new Set<string>();
  const values = new Map<string, { at: number; list: ConditionValue[] }>();
  for (const condition of conditions) {
    const key = JSON.stringify(condition);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    if (condition.op !== "eq" || typeof condition.value === "object") {
      folded.push(condition);
      continue;
    }
    const group = values.get(condition.field);
    if (group === undefined) {
      values.set(condition.field, {
        at: folded.length,
        list: [condition.value],
      });
      folded.push(condition);
    } else {
      group.list.push(condition.value);
    }
  }
  for (const [field, group] of values) {
    if (group.list.length > 1) {
      folded[group.at] = { op: "in", field, value: group.list };
    }
  }
  return sole(folded) ?? { op: "or", conditions: folded };
}

/**
 * `collect`, with every subject ref bound to `scope.subject` and the subject
 * attached (not enumerable) for `memberOf`, which needs its memberships.
 */
export function whereFromGrants(
  grants: readonly SnapshotGrant[],
  scope: WhereScope,
): WhereResult {
  const { condition, partial } = collect(grants, scope);
  const result = {
    condition: bindConditionRefs(condition, scope.subject),
    partial,
  };
  Object.defineProperty(result, "subject", {
    value: scope.subject,
    enumerable: false,
  });
  Object.defineProperty(result, "scopes", {
    value: scope.scopes,
    enumerable: false,
  });
  if (scope.resources !== undefined) {
    Object.defineProperty(result, "resources", {
      value: scope.resources,
      enumerable: false,
    });
  }
  // SAFETY: result has condition and partial, plus subject, scopes and resources defined above.
  return freezeDeep(result) as WhereResult;
}

/**
 * `subject` with `tenant` as its active tenant, for a `where()` asked for
 * another tenant than the subject's own. The subject itself when no tenant is
 * given or it already is the active one.
 */
export function subjectInTenant(
  subject: Subject,
  tenant: string | undefined,
): Subject {
  const principal = subject.principal;
  if (
    tenant === undefined ||
    principal === null ||
    principal.tenant === tenant
  ) {
    return subject;
  }
  return freezeCopy({ ...subject, principal: { ...principal, tenant } });
}
