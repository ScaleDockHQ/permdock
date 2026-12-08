import type { Permission } from "./permission-types.ts";
import type { Grant, Policy } from "./policy-types.ts";
import type { Scope } from "./scopes.ts";
import type { Actor, Principal, Subject } from "./subject.ts";

import { compact } from "./compact.ts";
import { freezeDeep } from "./freeze.ts";
import { authenticated } from "./grantee.ts";
import { findPermission } from "./permission-registry.ts";
import { tenantOf } from "./scopes.ts";

/**
 * The tenant a support session is bound to (`actor.tenant` when `actor.kind ===
 * 'support'`), or `undefined` when the session is not tenant-bound.
 */
export function supportTenantOf(actor: Actor | undefined): string | undefined {
  if (
    actor?.kind !== "support" ||
    typeof actor.tenant !== "string" ||
    actor.tenant === ""
  ) {
    return undefined;
  }
  return actor.tenant;
}

/**
 * The session kind a support session carries (`actor.sessionKind` when
 * `actor.kind === 'support'`), or `undefined` when absent.
 */
function supportSessionKindOf(actor: Actor | undefined): string | undefined {
  if (
    actor?.kind !== "support" ||
    typeof actor.sessionKind !== "string" ||
    actor.sessionKind === ""
  ) {
    return undefined;
  }
  return actor.sessionKind;
}

/**
 * Narrows a subject for a tenant-bound support session: drops every global role
 * and every membership outside `actor.tenant` (including managing-scope
 * memberships). A `requestedTenant` other than `actor.tenant` yields no
 * memberships and no active tenant. With no membership left, the tenant the
 * subject did not hold is the requested one, else `actor.tenant`, so the denial
 * is `no-membership` or `suspended`, not `no-tenant`.
 */
export function narrowSupportSubject(
  subject: Subject,
  scopes: readonly Scope[],
  requestedTenant?: string,
): Subject {
  const bound = supportTenantOf(subject.actor);
  if (bound === undefined || subject.principal === null) {
    return subject;
  }
  const outside = requestedTenant !== undefined && requestedTenant !== bound;
  const memberships = outside
    ? []
    : (subject.principal.memberships ?? []).filter(
        (membership) => tenantOf(membership, scopes) === bound,
      );
  const holds = memberships.length > 0;
  const activeTenant = !outside && holds ? bound : undefined;
  const principal: Principal = freezeDeep(
    compact<Principal>({
      ...subject.principal,
      roles: [],
      memberships,
      tenant: activeTenant,
      unheldTenant:
        activeTenant === undefined
          ? (requestedTenant ?? subject.principal.unheldTenant ?? bound)
          : undefined,
    }),
  );
  return freezeDeep({ ...subject, principal });
}

/**
 * Permission keys forbidden for `actor`'s support session kind by
 * `definePolicy({ scopes: { <name>: { support: { kind, forbid } } } })`.
 */
function supportForbiddenKeys(
  policy: Policy,
  actor: Actor | undefined,
): ReadonlySet<string> {
  const kind = supportSessionKindOf(actor);
  if (kind === undefined || policy.scopes.length === 0) {
    return EMPTY_SET;
  }
  for (const scope of policy.scopes) {
    if (scope.support?.kind === kind && scope.support.forbid.length > 0) {
      return new Set(scope.support.forbid);
    }
  }
  return EMPTY_SET;
}

const EMPTY_SET: ReadonlySet<string> = new Set();

export function isSupportForbidden(
  policy: Policy,
  actor: Actor | undefined,
  key: string,
): boolean {
  const kind = supportSessionKindOf(actor);
  if (kind === undefined || policy.scopes.length === 0) {
    return false;
  }
  for (const scope of policy.scopes) {
    if (scope.support?.kind === kind) {
      return scope.support.forbid.includes(key);
    }
  }
  return false;
}

export function supportForbidDeny(permission: Permission): Grant {
  return freezeDeep({
    permission,
    effect: "deny" as const,
    to: authenticated(),
    role: null,
    scope: "global" as const,
    name: "support-session",
    portable: true,
  });
}

/**
 * Synthetic deny grants for every permission forbidden in `actor`'s support
 * session kind, for snapshots and policy evaluation.
 */
export function supportForbidGrants(
  policy: Policy,
  actor: Actor | undefined,
): readonly Grant[] {
  const keys = supportForbiddenKeys(policy, actor);
  if (keys.size === 0) {
    return [];
  }
  const out: Grant[] = [];
  for (const key of keys) {
    const leaf = findPermission(policy.permissions, key);
    if (leaf !== undefined) {
      out.push(supportForbidDeny(leaf));
    }
  }
  return out;
}
