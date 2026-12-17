import type { Permission, ResourceNode } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";

import { listPermissions } from "./permission-registry.ts";

/** Every declared field class on `node` that lists `field`. */
export function fieldClassesOf(
  node: ResourceNode | undefined,
  field: string,
): readonly string[] {
  const classes = node?.fieldClasses;
  if (classes === undefined) {
    return [];
  }
  const out: string[] = [];
  for (const [name, fields] of Object.entries(classes)) {
    if (fields.includes(field)) {
      out.push(name);
    }
  }
  return out;
}

/** Every permission leaf on `resource` whose `meta.reveals` lists `className`. */
export function revealingLeaves(
  policy: Policy,
  resource: string,
  className: string,
): readonly Permission[] {
  return listPermissions(policy.vocabulary.permissions).filter(
    (leaf) =>
      leaf.resource === resource &&
      leaf.meta.reveals?.includes(className) === true,
  );
}
