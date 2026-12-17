import type { ActionMeta, Permission } from "./permission-types.ts";

import { compact } from "./compact.ts";
import { freezeDeep } from "./freeze.ts";
import { listPermissions } from "./permission-registry.ts";

/** One state transition action declared with `transitions()`. */
export type TransitionDefinition = ActionMeta & {
  /**
   * States the transition may run from; published in the catalog, never
   * evaluated by PermDock.
   */
  readonly from: readonly string[];
};

function humaniseAction(name: string): string {
  const spaced = name
    .replaceAll("_", " ")
    .replaceAll(/([a-z0-9])([A-Z])/gu, "$1 $2")
    .trim()
    .toLowerCase();
  if (spaced === "") {
    return name;
  }
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/**
 * Option factory that turns state-transition definitions into an action record
 * for `resource({ actions })`. Generates `title` and `description` when omitted
 * and preserves `from`, `class` and every other `ActionMeta` field.
 */
export function transitions<
  const D extends Readonly<Record<string, TransitionDefinition>>,
>(definition: D): { readonly [K in keyof D]: ActionMeta } {
  const out: Record<string, ActionMeta> = {};
  for (const [name, entry] of Object.entries(definition)) {
    if (
      !Array.isArray(entry.from) ||
      entry.from.length === 0 ||
      entry.from.some((state) => typeof state !== "string" || state === "")
    ) {
      throw new TypeError(
        `PermDock: transitions('${name}') requires a non-empty 'from' array of state names`,
      );
    }
    const from: readonly string[] = Object.freeze(entry.from.map(String));
    out[name] = compact<ActionMeta>({
      ...entry,
      from,
      title: entry.title ?? humaniseAction(name),
      description: entry.description ?? `Transition from ${from.join(", ")}`,
    });
  }
  // SAFETY: out has every key of D mapped to an ActionMeta object.
  return freezeDeep(out) as { readonly [K in keyof D]: ActionMeta };
}

/**
 * Returns every permission leaf in `tree` whose `meta.class` equals `name`, for
 * `allow(ofClass(permissions.rental, "post"))`. Throws when nothing matches so
 * a typo fails at policy definition time instead of silently granting nothing.
 */
export function ofClass(
  tree: { readonly [key: string]: unknown },
  name: string,
): readonly Permission[] {
  if (typeof name !== "string" || name === "") {
    throw new TypeError("PermDock: ofClass requires a non-empty class name");
  }
  // SAFETY: tree is a permission tree or resource subtree walked by listPermissions.
  const matched = listPermissions(tree as never).filter(
    (leaf) => leaf.meta.class === name,
  );
  if (matched.length === 0) {
    throw new Error(
      `PermDock: ofClass found no permissions with class '${name}'`,
    );
  }
  return Object.freeze(matched);
}
