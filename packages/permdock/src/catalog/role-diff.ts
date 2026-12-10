import type { CatalogDocument, CatalogGrant, CatalogRole } from "./types.ts";

import { canonicalJson } from "../core/canonical-json.ts";

/** One permission whose grants for a role differ between two catalogs. */
export type RolePermissionChange = {
  readonly permission: string;
  /**
   * `gained`: the role now allows it. `lost`: it no longer does. `changed`: the
   * allow stays but its conditions, fields, approval, scope or window differ.
   * `denied`: a deny for the role is new. `undenied`: a deny is gone.
   */
  readonly kind: "gained" | "lost" | "changed" | "denied" | "undenied";
};

/** One role's differences. */
export type RoleCatalogChange = {
  readonly role: string;
  readonly status: "added" | "removed" | "changed";
  /**
   * `CatalogRole` fields that differ (`assignable`, `max`, `for`, ...), sorted.
   * Empty for an added or removed role.
   */
  readonly attributes: readonly string[];
  /**
   * Permission changes for the role. Absent when either catalog was built
   * without the policy and carries no `grants` section.
   */
  readonly permissions?: readonly RolePermissionChange[];
};

export type RoleCatalogDiff = {
  /** Roles with at least one difference, sorted by key. */
  readonly roles: readonly RoleCatalogChange[];
  /**
   * `true` when permission changes were compared. `false` when a catalog has no
   * `grants` section; only role fields are then compared.
   */
  readonly grantsCompared: boolean;
};

function renames(after: CatalogDocument): ReadonlyMap<string, string> {
  return new Map(
    after.permissions.flatMap((item) =>
      (item.renamedFrom ?? []).map((old) => [old, item.key] as const),
    ),
  );
}

/** Canonical bodies of a role's grants of one effect, per permission. */
function grantsOf(
  grants: readonly CatalogGrant[],
  role: string,
  effect: "allow" | "deny",
  rename: ReadonlyMap<string, string>,
): ReadonlyMap<string, readonly string[]> {
  const out = new Map<string, string[]>();
  for (const grant of grants) {
    if (grant.role !== role || grant.effect !== effect) {
      continue;
    }
    const key = rename.get(grant.permission) ?? grant.permission;
    const { permission: _permission, ...body } = grant;
    out.set(key, [...(out.get(key) ?? []), canonicalJson(body)]);
  }
  for (const [key, bodies] of out) {
    out.set(key, bodies.toSorted());
  }
  return out;
}

function permissionChanges(
  before: readonly CatalogGrant[],
  after: readonly CatalogGrant[],
  role: string,
  rename: ReadonlyMap<string, string>,
): readonly RolePermissionChange[] {
  const out: RolePermissionChange[] = [];
  const noRename: ReadonlyMap<string, string> = new Map();
  const allowA = grantsOf(before, role, "allow", rename);
  const allowB = grantsOf(after, role, "allow", noRename);
  for (const [permission, bodies] of allowB) {
    const was = allowA.get(permission);
    if (was === undefined) {
      out.push({ permission, kind: "gained" });
    } else if (canonicalJson(was) !== canonicalJson(bodies)) {
      out.push({ permission, kind: "changed" });
    }
  }
  for (const permission of allowA.keys()) {
    if (!allowB.has(permission)) {
      out.push({ permission, kind: "lost" });
    }
  }
  const denyA = grantsOf(before, role, "deny", rename);
  const denyB = grantsOf(after, role, "deny", noRename);
  for (const permission of denyB.keys()) {
    if (!denyA.has(permission)) {
      out.push({ permission, kind: "denied" });
    }
  }
  for (const permission of denyA.keys()) {
    if (!denyB.has(permission)) {
      out.push({ permission, kind: "undenied" });
    }
  }
  return out.toSorted(
    (x, y) =>
      x.permission.localeCompare(y.permission) || x.kind.localeCompare(y.kind),
  );
}

const asRecord = (role: CatalogRole): Readonly<Record<string, unknown>> => role;

function attributeChanges(
  before: CatalogRole,
  after: CatalogRole,
): readonly string[] {
  const fields = new Set([...Object.keys(before), ...Object.keys(after)]);
  fields.delete("key");
  return [...fields]
    .filter(
      (field) =>
        canonicalJson(asRecord(before)[field] ?? null) !==
        canonicalJson(asRecord(after)[field] ?? null),
    )
    .toSorted();
}

/**
 * Compares the roles of two catalogs: which roles were added or removed, which
 * role fields changed, and for each role which permissions it gained, lost or
 * has changed grants for. A permission that `after` renamed (`renamedFrom`) is
 * compared under its new key, so a rename is not a loss and a gain. Pure and
 * read only; `permdock diff` reports the same catalogs as a whole.
 */
export function diffCatalogRoles(
  before: CatalogDocument,
  after: CatalogDocument,
): RoleCatalogDiff {
  const grantsCompared =
    before.grants !== undefined && after.grants !== undefined;
  const rename = renames(after);
  const rolesA = new Map((before.roles ?? []).map((item) => [item.key, item]));
  const rolesB = new Map((after.roles ?? []).map((item) => [item.key, item]));
  const keys = [...new Set([...rolesA.keys(), ...rolesB.keys()])].toSorted();
  const roles: RoleCatalogChange[] = [];
  for (const role of keys) {
    const a = rolesA.get(role);
    const b = rolesB.get(role);
    const permissions = grantsCompared
      ? permissionChanges(before.grants ?? [], after.grants ?? [], role, rename)
      : undefined;
    const permissionPart = permissions === undefined ? {} : { permissions };
    if (a === undefined || b === undefined) {
      roles.push({
        role,
        status: a === undefined ? "added" : "removed",
        attributes: [],
        ...permissionPart,
      });
      continue;
    }
    const attributes = attributeChanges(a, b);
    if (attributes.length > 0 || (permissions?.length ?? 0) > 0) {
      roles.push({ role, status: "changed", attributes, ...permissionPart });
    }
  }
  return { roles, grantsCompared };
}
