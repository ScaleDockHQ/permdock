import type { CustomGrant } from "./custom-roles.ts";
import type { DecideOptions } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Grant, Policy } from "./policy-types.ts";

import { isRecord } from "./compact.ts";
import { flattenGrantee } from "./grantee.ts";
import { getResource } from "./permission-registry.ts";
import { isRowPair } from "./row-pair.ts";
import { scopeList } from "./scopes.ts";
import { scopeField } from "./tenancy.ts";

type ScopeKeyReader = {
  /**
   * Reads a primitive cache key for `row`, or `undefined` to fall back to
   * `evaluate`.
   */
  readonly keyOf: (row: unknown) => string | undefined;
};

function isSimpleRoleGrant(grant: Grant): boolean {
  if (
    typeof grant.scope !== "string" ||
    grant.breakGlass !== undefined ||
    grant.where !== undefined ||
    grant.check !== undefined ||
    grant.closure !== undefined ||
    grant.graph === true ||
    grant.limit !== undefined ||
    grant.approval !== undefined ||
    grant.fields !== undefined ||
    grant.requires !== undefined ||
    grant.qualifier !== undefined
  ) {
    return false;
  }
  const grantees = flattenGrantee(grant.to);
  return (
    grantees.length > 0 &&
    grantees.every(
      (item) => item.kind === "role" && typeof item.scope === "string",
    )
  );
}

function primitiveTag(value: unknown): string | undefined {
  if (value === undefined) {
    return "u:";
  }
  if (value === null) {
    return "n:";
  }
  if (typeof value === "string") {
    return `s:${value}`;
  }
  if (typeof value === "number") {
    return `d:${String(value)}`;
  }
  if (typeof value === "boolean") {
    return value ? "b:1" : "b:0";
  }
  return undefined;
}

/**
 * When every candidate grant for `permission` is an unconditional role grant
 * (no row conditions, closures, relations, limits, approvals, fields or
 * qualifiers), `evaluate()` depends only on the row's scope-partition field
 * values. Returns a key reader so `filter()` can evaluate each distinct scope
 * tuple once per call instead of once per row.
 */
export function filterScopeKeyReader(
  policy: Policy,
  permission: Permission,
  customGrants: readonly CustomGrant[],
  options: DecideOptions,
  logged: boolean,
  trusted: boolean,
  hasDelegation: boolean,
  hasApprovalPolicies: boolean,
): ScopeKeyReader | undefined {
  if (
    logged ||
    !trusted ||
    hasDelegation ||
    hasApprovalPolicies ||
    policy.validate === "always" ||
    options.field !== undefined ||
    options.explain === true ||
    policy.approvalPolicies !== undefined
  ) {
    return undefined;
  }
  if (policy.qualifiers?.[permission.resource] !== undefined) {
    return undefined;
  }
  for (const grant of policy.index.grantsByKey.get(permission.key) ?? []) {
    if (!isSimpleRoleGrant(grant)) {
      return undefined;
    }
  }
  for (const item of customGrants) {
    if (
      item.grant.permission.key === permission.key &&
      !isSimpleRoleGrant(item.grant)
    ) {
      return undefined;
    }
  }
  const node = getResource(policy.permissions, permission.resource);
  const scopes = scopeList(policy.scopes);
  const fields: string[] = [];
  for (const scope of scopes) {
    const field = scopeField(node, scope.name, scopes);
    if (field !== undefined && !fields.includes(field)) {
      fields.push(field);
    }
    if (scope.key !== undefined && !fields.includes(scope.key)) {
      fields.push(scope.key);
    }
  }
  if (fields.length === 0) {
    return {
      keyOf: (row) => (isRecord(row) && !isRowPair(row) ? "" : undefined),
    };
  }
  if (fields.length === 1) {
    const [only] = fields;
    if (only === undefined) {
      return undefined;
    }
    return {
      keyOf: (row) =>
        isRecord(row) && !isRowPair(row)
          ? Object.hasOwn(row, only)
            ? primitiveTag(row[only])
            : "a:"
          : undefined,
    };
  }
  return {
    keyOf: (row): string | undefined => {
      if (!isRecord(row) || isRowPair(row)) {
        return undefined;
      }
      const parts: string[] = [];
      for (const field of fields) {
        const tag = Object.hasOwn(row, field) ? primitiveTag(row[field]) : "a:";
        if (tag === undefined) {
          return undefined;
        }
        parts.push(tag);
      }
      return parts.join("\u0000");
    },
  };
}
