import type { ExpandedSnapshot, SnapshotGrant } from "./snapshot-types.ts";

/**
 * The key of the non-enumerable member `expandSnapshot` sets on its result: the
 * grants by permission key, each list in snapshot order. A spread copy does not
 * carry it, so `grantsOf` scans there.
 */
const GRANTS_BY_KEY: unique symbol = Symbol("permdock.grantsByKey");

type GrantIndex = ReadonlyMap<string, readonly SnapshotGrant[]>;

/**
 * Sets the index on `snapshot`. The caller freezes `snapshot` next: the index
 * is only correct while `grants` cannot change.
 */
export function withGrantIndex<T extends ExpandedSnapshot>(snapshot: T): T {
  const index = new Map<string, SnapshotGrant[]>();
  for (const grant of snapshot.grants) {
    const list = index.get(grant.permission);
    if (list === undefined) {
      index.set(grant.permission, [grant]);
    } else {
      list.push(grant);
    }
  }
  Object.defineProperty(snapshot, GRANTS_BY_KEY, { value: index });
  return snapshot;
}

const NONE: readonly SnapshotGrant[] = Object.freeze([]);

/** The grants of `snapshot` for permission `key`, in snapshot order. */
export function grantsOf(
  snapshot: ExpandedSnapshot,
  key: string,
): readonly SnapshotGrant[] {
  const index: unknown = Reflect.get(snapshot, GRANTS_BY_KEY);
  if (index instanceof Map) {
    // SAFETY: only withGrantIndex writes this key, with a GrantIndex.
    return (index as GrantIndex).get(key) ?? NONE;
  }
  return snapshot.grants.filter((grant) => grant.permission === key);
}
