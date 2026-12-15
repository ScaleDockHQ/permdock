/**
 * `permdock/keys`: read the `GrantedKeySets` a server built with
 * `permdock.grantedKeySets()`, in client code that never loads the policy. It
 * imports nothing at run time, so a client bundle pays only for these lines.
 * Permissions are named by reference: a handle from `permdock gen --kind
 * client` or a leaf, compared by `key`.
 */
import type { GrantedKeySets } from "../core/check.ts";

export type { GrantedKeySets } from "../core/check.ts";

/** A permission as client code holds it: identity is by `key`. */
export type KeyedPermission = { readonly key: string };

/** The keys granted in one tenant, or without one. */
export type GrantedKeys = {
  /** The granted keys, ordered by key. */
  readonly keys: readonly string[];
  /**
   * Whether `permission` is granted; `false` for anything that is not a
   * permission.
   */
  readonly has: (permission: KeyedPermission) => boolean;
};

const NONE: GrantedKeys = Object.freeze({
  keys: Object.freeze([]),
  has: () => false,
});

function isIndex(value: unknown, length: number): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value < length
  );
}

/**
 * Whether `value` has the `GrantedKeySets` shape: key lists of strings, and
 * every index in range. Check JSON that crossed a network boundary before
 * reading it; `grantedKeysFor` reads a value that fails as granting nothing.
 */
export function isGrantedKeySets(value: unknown): value is GrantedKeySets {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  // SAFETY: an object read field by field; each field is checked below.
  const { sets, tenants, noTenant } = value as Partial<
    Record<keyof GrantedKeySets, unknown>
  >;
  if (
    !Array.isArray(sets) ||
    !sets.every(
      (set: unknown) =>
        Array.isArray(set) &&
        set.every((key: unknown) => typeof key === "string"),
    )
  ) {
    return false;
  }
  if (
    typeof tenants !== "object" ||
    tenants === null ||
    Array.isArray(tenants)
  ) {
    return false;
  }
  return (
    isIndex(noTenant, sets.length) &&
    Object.values(tenants).every((index) => isIndex(index, sets.length))
  );
}

/**
 * The keys granted in `tenant`, or without a tenant for `null` and `undefined`.
 * A tenant the sets do not list, and a value that is not a `GrantedKeySets`,
 * grant nothing.
 */
export function grantedKeysFor(
  sets: GrantedKeySets,
  tenant?: string | null,
): GrantedKeys {
  if (!isGrantedKeySets(sets)) {
    return NONE;
  }
  const index =
    tenant === undefined || tenant === null || tenant === ""
      ? sets.noTenant
      : Object.hasOwn(sets.tenants, tenant)
        ? sets.tenants[tenant]
        : undefined;
  const keys = index === undefined ? undefined : sets.sets[index];
  if (keys === undefined) {
    return NONE;
  }
  const granted = new Set(keys);
  return Object.freeze({
    keys,
    has: (permission: KeyedPermission): boolean =>
      typeof permission === "object" &&
      permission !== null &&
      typeof permission.key === "string" &&
      granted.has(permission.key),
  });
}
