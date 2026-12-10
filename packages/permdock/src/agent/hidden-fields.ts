import type { DecideOptions, PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";

import { freezeDeep } from "../core/freeze.ts";
import { ownGet, ownKeys } from "../core/paths.ts";

/**
 * The value that stands in for a field the subject may not read, so a model
 * learns that the field exists and was withheld rather than empty.
 */
export type HiddenField = { readonly hidden: true };

/** The one `HiddenField` value; compare with `isHiddenField`. */
export const HIDDEN_FIELD: HiddenField = Object.freeze({ hidden: true });

/** Each field of `T`, or `HiddenField` where the subject may not read it. */
export type MarkedRow<T> = { readonly [K in keyof T]: T[K] | HiddenField };

/** Whether `value` is the hidden-field marker. */
export function isHiddenField(value: unknown): value is HiddenField {
  return (
    value === HIDDEN_FIELD ||
    (value !== null &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      Object.keys(value).length === 1 &&
      ownGet(value, "hidden") === true)
  );
}

/**
 * `row` for a model or an MCP client: `null` when the subject may not read the
 * row, else a frozen copy in which every own field a field-level grant hides
 * holds `HIDDEN_FIELD` in place of its value. The row is decided once, like
 * `permdock.can`, and each field like `permdock.pick`; a throw is `null`.
 */
export function markHiddenFields<T extends object>(
  permdock: Pick<PermDock, "can" | "pick">,
  permission: Permission<string, T, "instance">,
  row: T,
  options?: DecideOptions,
): MarkedRow<T> | null {
  if (row === null || typeof row !== "object" || Array.isArray(row)) {
    return null;
  }
  try {
    if (!permdock.can(permission, row, options)) {
      return null;
    }
    const visible: object = permdock.pick(permission, row, options);
    const out: Record<string, unknown> = {};
    for (const key of ownKeys(row)) {
      out[key] = Object.hasOwn(visible, key)
        ? ownGet(visible, key)
        : HIDDEN_FIELD;
    }
    // SAFETY: out holds every own key of row, each with its value or HIDDEN_FIELD.
    return freezeDeep(out) as MarkedRow<T>;
  } catch {
    return null;
  }
}
