import type { InstanceHandle } from "./internals.ts";
import type { Permission } from "./permission-types.ts";
import type { PrincipalDisplay } from "./principal-source.ts";
import type { Membership } from "./subject.ts";
import type { Role } from "./vocabulary.ts";

import { compact } from "./compact.ts";
import { listInternalsOf } from "./internals.ts";
import { lastUsedAt } from "./last-used.ts";
import { principalDisplay } from "./principal-display.ts";
import { loadPrincipal } from "./principal-source.ts";
import { scopeList, tenantOf } from "./scopes.ts";
import { isMembershipExpired, isSuspendedIn } from "./tenancy.ts";

/**
 * What one principal holds in one tenant, for a member page, an offboarding
 * check or an access review. It lists and never grants.
 */
export type AccessSummary = {
  readonly principal: string;
  readonly tenant: string;
  /** The principal's `PrincipalSource.display` entry, when the source has one. */
  readonly display?: PrincipalDisplay;
  /**
   * The live memberships in the tenant, and those on a resource, which carry no
   * tenant.
   */
  readonly memberships: readonly Membership[];
  /** As `heldRoles()` answers for the principal: global roles included, by rank. */
  readonly roles: readonly Role[];
  /** As `grantedPermissions()` answers for the principal: type-level grants. */
  readonly permissions: readonly Permission[];
  /** The tenant lists the principal in `suspendedIn` or `disabledIn`. */
  readonly suspended: boolean;
  /** `MembershipSource.lastUsed` for the principal, as an RFC 3339 string. */
  readonly lastUsedAt?: string;
};

/**
 * What the principal `principalId` holds in this instance's active tenant,
 * loaded from `principals` with no actor and no delegation, as `decideFor`
 * loads it. It grants this instance nothing and never throws. `null` when the
 * caller is anonymous or has no active tenant, there is no `principals`, the
 * principal is unknown or outside the tenant, a source throws, or the instance
 * was built from a snapshot.
 */
export async function accessSummary(
  permdock: InstanceHandle,
  principalId: string,
): Promise<AccessSummary | null> {
  const internals = listInternalsOf(permdock);
  const tenant = internals?.subject.principal?.tenant;
  if (internals === undefined || tenant === undefined) {
    return null;
  }
  try {
    const loaded = await loadPrincipal(
      internals.env.principals,
      principalId,
      tenant,
    );
    if (loaded === null) {
      return null;
    }
    const [display, used] = await Promise.all([
      principalDisplay(internals.env.principals, [loaded.id]),
      lastUsedAt(internals.env.memberships, tenant, [loaded.id]),
    ]);
    const shown = compact({
      display: display.get(loaded.id),
      lastUsedAt: used.get(loaded.id),
    });
    const none = (): AccessSummary =>
      Object.freeze({
        principal: loaded.id,
        tenant,
        memberships: Object.freeze([]),
        roles: Object.freeze([]),
        permissions: Object.freeze([]),
        suspended: true,
        ...shown,
      });
    if (isSuspendedIn(loaded, tenant)) {
      return none();
    }
    const target = await internals.env.targets(loaded, tenant);
    const held = target.subject.principal;
    if (held === null) {
      return null;
    }
    if (isSuspendedIn(held, tenant)) {
      return none();
    }
    const outside =
      held.tenant !== tenant &&
      (loaded.kind !== "contact" || target.tenants().length > 0);
    if (outside) {
      return null;
    }
    const scopes = scopeList(internals.policy.scopes);
    const now = internals.now();
    return Object.freeze({
      principal: loaded.id,
      tenant,
      memberships: Object.freeze(
        target
          .memberships()
          .filter(
            (membership) =>
              !isMembershipExpired(membership, now) &&
              (membership.on !== undefined ||
                tenantOf(membership, scopes) === tenant),
          ),
      ),
      roles: Object.freeze([...target.heldRoles()]),
      permissions: Object.freeze([...target.grantedPermissions()]),
      suspended: false,
      ...shown,
    });
  } catch {
    return null;
  }
}
