import type { AuthEvent } from "./event-types.ts";
import type { Policy } from "./policy-types.ts";
import type { CustomRole, CustomRoleGrant } from "./subject.ts";

import { isReadonlyArray } from "./compact.ts";
import { findPermission } from "./permission-registry.ts";
import { qualifierField } from "./policy.ts";
import { isThenable } from "./thenable.ts";

/**
 * The grammar of a qualifier value: a slug or an id, at most 128 characters,
 * never `@` or `#`, so the stored entry `<permission>@<value>` and the SQL
 * grant key `<grant key>@<value>` split at the first `@`.
 */
export const QUALIFIER_VALUE: RegExp = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u;

/**
 * Answers whether `value` is a known qualifier of `resource` for `tenant`
 * (`undefined` for a shared or platform custom role). The pure helpers take it
 * as `qualifiers`; without it every qualifier is unknown.
 */
export type QualifierCheck = (
  resource: string,
  value: string,
  tenant: string | undefined,
) => boolean;

/** One `QualifierSource.known` question. */
export type QualifierQuery = {
  readonly resource: string;
  /** The custom role's tenant; absent for a shared or platform custom role. */
  readonly tenant?: string;
  /** The values the loaded custom roles name, sorted and distinct. */
  readonly values: readonly string[];
};

/**
 * The known values of each qualified resource, such as the object types a
 * tenant defined. `getPermDock` asks once per resource and tenant for the
 * values its custom roles name; a value it does not return, or a throw, drops
 * the grant as `unknown-qualifier`.
 */
export type QualifierSource = {
  /** Names the implementation in errors and events. */
  readonly name?: string;
  /** The values among `query.values` that exist. */
  known: (
    query: QualifierQuery,
  ) => readonly string[] | Promise<readonly string[]>;
};

/**
 * Per resource, the known values: one list for every tenant, or a list per
 * tenant id (`"*"` for shared and platform custom roles).
 */
export type MemoryQualifierValues = Readonly<
  Record<
    string,
    readonly string[] | Readonly<Record<string, readonly string[]>>
  >
>;

/** The in-process `QualifierSource`: fixed values per resource. */
export function memoryQualifierSource(
  values: MemoryQualifierValues,
): QualifierSource {
  const lists = new Map<string, readonly string[] | Map<string, Set<string>>>();
  for (const [resource, entry] of Object.entries(values)) {
    if (isReadonlyArray(entry)) {
      lists.set(
        resource,
        entry.filter((value) => typeof value === "string"),
      );
      continue;
    }
    const byTenant = new Map<string, Set<string>>();
    for (const [tenant, list] of Object.entries(entry)) {
      byTenant.set(tenant, new Set(list));
    }
    lists.set(resource, byTenant);
  }
  return Object.freeze({
    name: "memory",
    known: (query: QualifierQuery): readonly string[] => {
      const entry = Object.hasOwn(values, query.resource)
        ? lists.get(query.resource)
        : undefined;
      if (entry === undefined) {
        return [];
      }
      const allowed =
        entry instanceof Map ? entry.get(query.tenant ?? "*") : new Set(entry);
      return query.values.filter((value) => allowed?.has(value) === true);
    },
  });
}

function isRecordValue(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === "object";
}

/**
 * `role` with its `leading` qualifier written onto each own allow it reaches:
 * an instance permission of a resource whose qualifier field is the leading
 * `field`. The leading value overrides a qualifier the grant names, so no grant
 * of the role reaches past it. A `leading` that is not a `{ field, value }`
 * pair in the qualifier grammar leaves the role granting nothing of its own. A
 * role without `leading`, and one already carrying it on every reachable allow,
 * is returned as is, so caches keyed by role identity and the checked marks
 * stay.
 */
export function expandLeading(policy: Policy, role: CustomRole): CustomRole {
  // SAFETY: a stored role may carry any value here; each field is checked below.
  const leading: unknown = (role as { readonly leading?: unknown }).leading;
  if (leading === undefined) {
    return role;
  }
  if (
    !isRecordValue(leading) ||
    typeof leading["field"] !== "string" ||
    leading["field"] === "" ||
    typeof leading["value"] !== "string" ||
    !QUALIFIER_VALUE.test(leading["value"])
  ) {
    return Object.freeze({ ...role, grants: [] });
  }
  const field = leading["field"];
  const value = leading["value"];
  let changed = false;
  const own: readonly CustomRoleGrant[] = Array.isArray(role.grants)
    ? role.grants
    : [];
  const grants = own.map((grant): CustomRoleGrant => {
    // SAFETY: a stored grant may be any value; the fields read below are checked.
    const entry = grant as unknown;
    if (!isRecordValue(entry) || (entry["effect"] ?? "allow") !== "allow") {
      return grant;
    }
    const key = entry["permission"];
    const leaf =
      typeof key === "string"
        ? findPermission(policy.permissions, key)
        : undefined;
    if (
      leaf?.kind !== "instance" ||
      qualifierField(policy, leaf.resource) !== field ||
      entry["qualifier"] === value
    ) {
      return grant;
    }
    changed = true;
    return Object.freeze({ ...grant, qualifier: value });
  });
  return changed ? Object.freeze({ ...role, grants }) : role;
}

const KNOWN: unique symbol = Symbol("permdock.qualifier-known");

type CheckedGrant = CustomRoleGrant & { readonly [KNOWN]?: true };

/**
 * Whether a stored grant's qualifier was checked against the source. The mark
 * is a symbol, so data read from storage or a token can never carry it.
 */
export function isKnownQualifier(grant: object): boolean {
  // SAFETY: reads the symbol mark only; a plain object answers undefined.
  return (grant as CheckedGrant)[KNOWN] === true;
}

/** The tenant a custom role's qualifiers are looked up in. */
function tenantOf(role: CustomRole): string | undefined {
  return role.shared === true || role.scope === "global"
    ? undefined
    : typeof role.tenant === "string"
      ? role.tenant
      : undefined;
}

/**
 * The resource of a qualified allow, when the entry could reach anything: an
 * instance permission of a resource that declares a qualifier, with a value in
 * the grammar.
 */
function qualifiedResource(policy: Policy, grant: unknown): string | undefined {
  if (grant === null || typeof grant !== "object") {
    return undefined;
  }
  // SAFETY: a non-null object checked above; each field stays unknown until checked.
  const entry = grant as Readonly<Record<string, unknown>>;
  const value = entry["qualifier"];
  const key = entry["permission"];
  if (
    typeof value !== "string" ||
    !QUALIFIER_VALUE.test(value) ||
    typeof key !== "string" ||
    (entry["effect"] ?? "allow") !== "allow"
  ) {
    return undefined;
  }
  const leaf = findPermission(policy.permissions, key);
  return leaf?.kind === "instance" &&
    qualifierField(policy, leaf.resource) !== undefined
    ? leaf.resource
    : undefined;
}

function hasQualified(policy: Policy, role: CustomRole): boolean {
  return (
    Array.isArray(role.grants) &&
    role.grants.some((grant) => qualifiedResource(policy, grant) !== undefined)
  );
}

/**
 * `roles` with every qualified allow that `check` knows marked as checked. A
 * role without a qualified allow is returned as is, so caches keyed by role
 * identity keep working.
 */
export function markQualifiers(
  policy: Policy,
  roles: readonly CustomRole[],
  check: QualifierCheck | undefined,
): readonly CustomRole[] {
  if (check === undefined || policy.qualifiers === undefined) {
    return roles;
  }
  return roles.map((original) => {
    const role = expandLeading(policy, original);
    if (!hasQualified(policy, role)) {
      return role;
    }
    const tenant = tenantOf(role);
    const grants = (role.grants ?? []).map((grant): CustomRoleGrant => {
      const resource = qualifiedResource(policy, grant);
      if (resource === undefined || grant.qualifier === undefined) {
        return grant;
      }
      let known = false;
      try {
        known = check(resource, grant.qualifier, tenant) === true;
      } catch {
        known = false;
      }
      return known ? Object.freeze({ ...grant, [KNOWN]: true }) : grant;
    });
    return Object.freeze({ ...role, grants });
  });
}

function queryKey(resource: string, tenant: string | undefined): string {
  return `${resource}\u0000${tenant ?? ""}`;
}

/**
 * Asks `source` about every qualifier the loaded custom roles name, once per
 * resource and tenant, and marks the known ones. A throw or rejection knows
 * nothing for that question and reports `source-threw`; without a source every
 * qualifier stays unknown.
 */
export function loadQualifiers(
  policy: Policy,
  roles: readonly CustomRole[],
  source: QualifierSource | undefined,
  auth: AuthEvent[],
): readonly CustomRole[] | Promise<readonly CustomRole[]> {
  if (source === undefined || policy.qualifiers === undefined) {
    return roles;
  }
  const asked = new Map<string, QualifierQuery>();
  const values = new Map<string, Set<string>>();
  for (const original of roles) {
    if (original === null || typeof original !== "object") {
      continue;
    }
    const role = expandLeading(policy, original);
    if (!hasQualified(policy, role)) {
      continue;
    }
    const tenant = tenantOf(role);
    for (const grant of role.grants ?? []) {
      const resource = qualifiedResource(policy, grant);
      if (resource === undefined || grant.qualifier === undefined) {
        continue;
      }
      const key = queryKey(resource, tenant);
      const set = values.get(key) ?? new Set<string>();
      set.add(grant.qualifier);
      values.set(key, set);
      asked.set(key, {
        resource,
        ...(tenant === undefined ? {} : { tenant }),
        values: [],
      });
    }
  }
  if (asked.size === 0) {
    return roles;
  }
  const failed = (): readonly string[] => {
    auth.push({
      reason: "source-threw",
      source: "qualifiers",
      ...(source.name === undefined ? {} : { name: source.name }),
    });
    return [];
  };
  const keys = [...asked.keys()];
  const answers = keys.map((key) => {
    const base = asked.get(key);
    const query: QualifierQuery = {
      ...base,
      resource: base?.resource ?? "",
      values: [...(values.get(key) ?? [])].toSorted(),
    };
    try {
      return source.known(query);
    } catch {
      return failed();
    }
  });
  const finish = (lists: readonly unknown[]): readonly CustomRole[] => {
    const known = new Map<string, ReadonlySet<string>>();
    for (const [index, key] of keys.entries()) {
      const list = lists[index];
      known.set(
        key,
        new Set(
          Array.isArray(list)
            ? list.filter((item): item is string => typeof item === "string")
            : [],
        ),
      );
    }
    return markQualifiers(
      policy,
      roles,
      (resource, value, tenant) =>
        known.get(queryKey(resource, tenant))?.has(value) === true,
    );
  };
  if (answers.some((item) => isThenable(item))) {
    return Promise.all(
      answers.map((item) => Promise.resolve(item).catch(failed)),
    ).then(finish);
  }
  return finish(answers);
}
