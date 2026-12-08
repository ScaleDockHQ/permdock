/**
 * How many entries a bounded map keeps. A request that walks more tenants or
 * teams than this drops the oldest entry and computes it again.
 */
export const BOUNDED_LIMIT = 256;

/**
 * `map.get(key)`, built by `create` when absent. A full map drops its oldest
 * entry first.
 */
export function boundedGet<K, V>(map: Map<K, V>, key: K, create: () => V): V {
  const known = map.get(key);
  if (known !== undefined) {
    return known;
  }
  if (map.size >= BOUNDED_LIMIT) {
    const oldest = map.keys().next();
    if (oldest.done !== true) {
      map.delete(oldest.value);
    }
  }
  const made = create();
  map.set(key, made);
  return made;
}
