import type { Condition } from "../conditions/ast.ts";
import type { Grantee } from "./grantee.ts";
import type { PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { SnapshotGrantTerms } from "./snapshot-types.ts";

import { canonicalJson } from "./canonical-json.ts";
import { findPermission } from "./permission-registry.ts";
import { sha256Digest } from "./sha256.ts";
import { expandGrants } from "./snapshot-compact.ts";

const PREFIX = "gf1:";

/** Grant terms that name a role or a grantee instead of deciding. */
const NAMES: ReadonlySet<string> = new Set([
  "role",
  "name",
  "meta",
  "to",
  "membership",
]);

/**
 * Condition operators whose answer depends on something the grants do not
 * carry.
 */
const LIVE_OPS: ReadonlySet<string> = new Set([
  "opaque",
  "sqlFunction",
  "liveSession",
]);

function conditionIsLive(condition: Condition | undefined): boolean {
  if (condition === undefined) {
    return false;
  }
  if (LIVE_OPS.has(condition.op)) {
    return true;
  }
  if (condition.op === "and" || condition.op === "or") {
    return condition.conditions.some(conditionIsLive);
  }
  return condition.op === "not" && conditionIsLive(condition.condition);
}

/**
 * What a grant decides, without the name of the role that carries it: two roles
 * that grant the same permission under the same terms read the same rows.
 */
function decisive(terms: SnapshotGrantTerms): unknown {
  const rest = Object.fromEntries(
    Object.entries(terms).filter(([key]) => !NAMES.has(key)),
  );
  const { to, membership } = terms;
  const grantees: readonly Grantee[] = Array.isArray(to) ? to : [to];
  const direct = grantees.filter((grantee) => grantee.kind !== "role");
  return {
    ...rest,
    ...(direct.length === 0 ? {} : { to: direct }),
    ...(membership === undefined
      ? {}
      : {
          membership: {
            scope: membership.scope,
            id: membership.id,
            ...(membership.expiresAt === undefined
              ? {}
              : { expiresAt: membership.expiresAt }),
          },
        }),
  };
}

/** The grants `grantFingerprint` digests, before the digest. */
export type FingerprintParts = {
  readonly tenant: string;
  readonly grants: readonly {
    readonly permission: string;
    readonly terms: SnapshotGrantTerms;
    readonly decisive: unknown;
  }[];
  readonly notEntitled: readonly string[];
};

/**
 * What `grantFingerprint` digests, or `null` in each case it returns `null`
 * for.
 */
export function fingerprintParts(
  permdock: PermDock,
  permissions: readonly (Permission | string)[],
): FingerprintParts | null {
  const principal = permdock.subject.principal;
  if (principal?.tenant === undefined) {
    return null;
  }
  const leaves: Permission[] = [];
  for (const wanted of permissions) {
    const leaf =
      typeof wanted === "string"
        ? findPermission(permdock.permissions, wanted)
        : wanted;
    if (leaf === undefined) {
      return null;
    }
    leaves.push(leaf);
  }
  if (leaves.length === 0) {
    return null;
  }
  const snapshot = permdock.snapshot({ include: leaves, omitAssignable: true });
  if (
    snapshot.simulated === true ||
    snapshot.local === true ||
    snapshot.subject.delegation !== undefined ||
    (snapshot.delegated?.length ?? 0) > 0
  ) {
    return null;
  }
  const keys = new Set(leaves.map((leaf) => leaf.key));
  const grants = expandGrants(snapshot)
    .grants.filter((grant) => keys.has(grant.permission))
    .map(({ permission, ...terms }) => ({
      permission,
      terms,
      decisive: decisive(terms),
    }));
  if (
    grants.some(
      ({ terms }) =>
        terms.portable === false ||
        conditionIsLive(terms.where) ||
        conditionIsLive(terms.check),
    )
  ) {
    return null;
  }
  if (!grants.some(({ terms }) => terms.effect === "allow")) {
    return null;
  }
  const notEntitled = (snapshot.notEntitled ?? [])
    .filter((entry) => keys.has(entry.permission))
    .map(({ permission }) => permission)
    .toSorted();
  return { tenant: principal.tenant, grants, notEntitled };
}

/** The `gf1:` digest of `parts`, with `decisive` standing in for each grant. */
export function digestParts(
  parts: FingerprintParts,
  decisiveOf: (grant: FingerprintParts["grants"][number]) => unknown = (
    grant,
  ) => grant.decisive,
  extra: Readonly<Record<string, unknown>> = {},
): string {
  const digest = sha256Digest(
    canonicalJson({
      tenant: parts.tenant,
      grants: parts.grants
        .map((grant) =>
          canonicalJson({
            permission: grant.permission,
            terms: decisiveOf(grant),
          }),
        )
        .toSorted(),
      notEntitled: parts.notEntitled,
      ...extra,
    }),
  );
  return digest.slice("sha-256:".length);
}

/**
 * A digest of what `permdock` grants for `permissions` in its tenant, or `null`
 * when it grants none of them or when the grants depend on state the digest
 * cannot name. Callers with equal digests hold the same grants, denials,
 * conditions, approval floors and memberships for those permissions.
 *
 * The digest describes the grants and never the caller. A condition that reads
 * the principal, such as `where: { ownerId: principal.id }`, is the same grant
 * for every holder and selects different rows for each, so equal digests mean
 * equal rows only for a read whose filter does not read the principal. The
 * better-supabase provider shares only tables it classes `tenant` for that
 * reason.
 *
 * `null` for a delegated, simulated or tenant-less instance and for a grant
 * whose condition is `opaque`, a `sqlFunction`, a `liveSession` check or not
 * `portable`: those depend on state the digest cannot name.
 */
export function grantFingerprint(
  permdock: PermDock,
  permissions: readonly (Permission | string)[],
): string | null {
  const parts = fingerprintParts(permdock, permissions);
  return parts === null ? null : `${PREFIX}${digestParts(parts)}`;
}
