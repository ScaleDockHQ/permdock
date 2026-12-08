import type { RowPair } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Principal } from "./subject.ts";

import { isForbiddenKey } from "./paths.ts";

export function isRowPair(value: unknown): value is RowPair<unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    "current" in value &&
    "next" in value
  );
}

/**
 * The row a `where` reads and the row a `check` reads. An instance check takes
 * a `{ current, next }` pair or one row for both; a collection check has no
 * current row, only the input it creates.
 */
export function rowValues(
  permission: Permission,
  data: unknown,
): { readonly current: unknown; readonly next: unknown } {
  if (permission.kind === "collection") {
    return { current: undefined, next: data };
  }
  if (permission.kind === "instance" && isRowPair(data)) {
    return { current: data.current, next: data.next };
  }
  return { current: data, next: data };
}

/**
 * The row a rowless instance check on a `self` resource reads: the principal's
 * id under `idField` and, when the first scope partitions the resource, the
 * active tenant under `tenantField`. `undefined` keeps the check rowless: no
 * principal, or a partitioned resource with no active tenant.
 */
export function selfRow(
  principal: Principal | null | undefined,
  idField: string,
  tenantField: string | undefined,
): Readonly<Record<string, string>> | undefined {
  if (
    principal === null ||
    principal === undefined ||
    isForbiddenKey(idField)
  ) {
    return undefined;
  }
  if (tenantField === undefined) {
    return Object.freeze({ [idField]: principal.id });
  }
  const tenant = principal.tenant;
  if (tenant === undefined || isForbiddenKey(tenantField)) {
    return undefined;
  }
  return Object.freeze({ [tenantField]: tenant, [idField]: principal.id });
}

/**
 * The row's id under `field` as a string, or `*` when the row has no string or
 * number there.
 */
export function rowIdOf(row: unknown, field = "id"): string {
  if (row === null || typeof row !== "object" || !Object.hasOwn(row, field)) {
    return "*";
  }
  const id: unknown = Reflect.get(row, field);
  return typeof id === "string" || typeof id === "number" ? String(id) : "*";
}
