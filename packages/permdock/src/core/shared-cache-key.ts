import type { Condition } from "../conditions/ast.ts";
import type { FingerprintParts } from "./grant-fingerprint.ts";
import type { PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";

import { bindConditionRefs } from "../conditions/bind.ts";
import { digestParts, fingerprintParts } from "./grant-fingerprint.ts";
import { sha256Digest } from "./sha256.ts";

const PREFIX = "sck1:";

/** Operators whose rows depend on relations the caller holds, not on the grant. */
const CALLER_OPS: ReadonlySet<string> = new Set(["memberOf", "related"]);

function readsRelations(condition: Condition | undefined): boolean {
  if (condition === undefined) {
    return false;
  }
  if (CALLER_OPS.has(condition.op)) {
    return true;
  }
  if (condition.op === "and" || condition.op === "or") {
    return condition.conditions.some(readsRelations);
  }
  return condition.op === "not" && readsRelations(condition.condition);
}

function bound(
  condition: Condition | undefined,
  permdock: PermDock,
): Condition | undefined {
  return condition === undefined
    ? undefined
    : bindConditionRefs(condition, permdock.subject);
}

/**
 * A key for a cache entry shared between callers, such as a `'use cache:
 * remote'` function that reads rows under `permissions`. Callers with equal
 * keys read the same rows for those permissions.
 *
 * It starts from the `grantFingerprint` digest and binds the caller where the
 * grants read the caller: every `principal.*` and `context.*` reference in a
 * `where` or `check` is replaced by the caller's value before the digest, so
 * `where: { ownerId: principal.id }` gives each owner a key of their own. A
 * grant whose condition is `memberOf` or `related` reads the relations the
 * caller holds, which the grants do not carry, so its key also names the
 * principal. Grants that read nothing of the caller share one key across the
 * tenant.
 *
 * `null` wherever `grantFingerprint` is `null`. The key covers the grants, not
 * the query: put the query's own arguments in the cache key next to it.
 */
export function sharedCacheKey(
  permdock: PermDock,
  permissions: readonly (Permission | string)[],
): string | null {
  const parts: FingerprintParts | null = fingerprintParts(
    permdock,
    permissions,
  );
  if (parts === null) {
    return null;
  }
  const relational = parts.grants.some(
    ({ terms }) => readsRelations(terms.where) || readsRelations(terms.check),
  );
  const principal = permdock.subject.principal;
  const digest = digestParts(
    parts,
    (grant) => {
      if (grant.terms.where === undefined && grant.terms.check === undefined) {
        return grant.decisive;
      }
      // SAFETY: decisive() returns a plain record built from the grant terms.
      const terms = grant.decisive as Readonly<Record<string, unknown>>;
      return {
        ...terms,
        ...(grant.terms.where === undefined
          ? {}
          : { where: bound(grant.terms.where, permdock) }),
        ...(grant.terms.check === undefined
          ? {}
          : { check: bound(grant.terms.check, permdock) }),
      };
    },
    relational && principal !== null
      ? { caller: sha256Digest(principal.id) }
      : {},
  );
  return `${PREFIX}${digest}`;
}
