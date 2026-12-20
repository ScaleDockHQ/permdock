import type { Condition } from "../conditions/ast.ts";
import type { RoleGrantee } from "./grantee.ts";
import type { Grant, Policy } from "./policy-types.ts";
import type { QualifierCheck } from "./qualifiers.ts";
import type { Scope } from "./scopes.ts";
import type { CustomRole, CustomRoleGrant, Membership } from "./subject.ts";

import { canonicalJson } from "./canonical-json.ts";
import { isReadonlyArray } from "./compact.ts";
import { freezeDeep } from "./freeze.ts";
import { flattenGrantee } from "./grantee.ts";
import { sameId } from "./ids.ts";
import { isForbiddenKey } from "./paths.ts";
import { formerKeys } from "./permission-leaf.ts";
import { findPermission } from "./permission-registry.ts";
import {
  declaredRoleNames,
  grantList,
  levelCondition,
  qualifierField,
} from "./policy.ts";
import {
  QUALIFIER_VALUE,
  isKnownQualifier,
  expandLeading,
  markQualifiers,
} from "./qualifiers.ts";
import { soleRole } from "./resolve-index.ts";
import {
  customRoleOwnerOf,
  normalizeMemberships,
  resolveScope,
  scopeList,
} from "./scopes.ts";
import { findRole } from "./vocabulary.ts";

export type CustomRoleDropReason =
  | "unknown-permission"
  | "outside-ceiling"
  | "condition-not-allowed"
  | "unknown-level"
  | "unknown-qualifier";

/**
 * Why part of a custom role was left out: a permission, or an undeclared
 * include.
 */
export type CustomRoleDrop =
  | {
      readonly permission: string;
      readonly reason: CustomRoleDropReason;
      /** The stored level, for `unknown-level`. */
      readonly level?: string;
      /** The stored qualifier, for `unknown-qualifier`. */
      readonly qualifier?: string;
    }
  | { readonly role: string; readonly reason: "unknown-role" }
  /**
   * A shared custom role already has this name; the tenant role would be
   * ignored.
   */
  | { readonly role: string; readonly reason: "name-taken" };

/** A stored grant that named a permission by a key it was renamed from. */
export type CustomRoleRename = { readonly from: string; readonly to: string };

export type ResolvedCustomRole = {
  /**
   * Declared grants re-targeted to the custom role; conditions and approvals
   * kept.
   */
  readonly grants: readonly Grant[];
  readonly dropped: readonly CustomRoleDrop[];
  /**
   * Grants stored under a former key (`definePermissions` `renamed`), resolved
   * to the current one.
   */
  readonly renamed: readonly CustomRoleRename[];
};

export type CustomRoleValidation = {
  readonly ok: boolean;
  /** Permission keys the role allows after the ceiling, sorted. */
  readonly permissions: readonly string[];
  readonly dropped: readonly CustomRoleDrop[];
  /** Grants to rewrite in storage: each still resolves, under its current key. */
  readonly renamed: readonly CustomRoleRename[];
};

/**
 * The current key for a stored key, current or former; `undefined` when
 * neither.
 */
function currentKey(policy: Policy, raw: string): string | undefined {
  const leaf = findPermission(policy.permissions, raw);
  if (leaf === undefined) {
    return undefined;
  }
  return leaf.key === raw || formerKeys(leaf).includes(raw)
    ? leaf.key
    : undefined;
}

/** A resolved custom-role grant and the role it belongs to. */
export type CustomGrant = { readonly grant: Grant; readonly role: CustomRole };

const GRANT_KEYS: ReadonlySet<string> = new Set([
  "permission",
  "effect",
  "level",
  "qualifier",
]);

/** One narrowing of an own allow: a level or a qualifier value. */
type Narrowing = {
  readonly condition: Condition;
  readonly level?: string;
  readonly qualifier?: string;
};

/**
 * Every narrowing of a permission an own allow reaches, keyed `l:<level>` or
 * `q:<value>`: `'all'` for an allow without one.
 */
type AllowLevels = "all" | Map<string, Narrowing>;

/** `where` narrowed by a level; the empty level (`{}`) leaves it as is. */
function andWhere(
  where: Condition | undefined,
  level: Condition,
): Condition | undefined {
  if (level.op === "and" && level.conditions.length === 0) {
    return where;
  }
  if (where === undefined) {
    return level;
  }
  const seen = new Set<string>();
  const unique = [
    ...(where.op === "and" ? where.conditions : [where]),
    level,
  ].filter((item) => {
    const key = canonicalJson(item);
    const fresh = !seen.has(key);
    seen.add(key);
    return fresh;
  });
  return unique.length === 1
    ? (unique[0] ?? level)
    : { op: "and", conditions: unique };
}

/** A ceiling grant narrowed by a level's condition and marked with the level. */
export function leveled(
  grant: Grant,
  level: string,
  condition: Condition,
): Grant {
  return narrowed(grant, { condition, level });
}

/** A ceiling grant narrowed by a level or a qualifier, and marked with it. */
function narrowed(grant: Grant, narrowing: Narrowing): Grant {
  const { condition } = narrowing;
  const where = andWhere(grant.where, condition);
  const check =
    grant.check === undefined ? undefined : andWhere(grant.check, condition);
  return freezeDeep({
    ...grant,
    ...(narrowing.level === undefined ? {} : { level: narrowing.level }),
    ...(narrowing.qualifier === undefined
      ? {}
      : { qualifier: narrowing.qualifier }),
    ...(where === undefined ? {} : { where }),
    ...(check === undefined ? {} : { check }),
  });
}

/** The condition a qualifier value ANDs into a grant: `<field> = <value>`. */
function qualifierCondition(field: string, value: string): Condition {
  return { op: "eq", field, value };
}

export type ResolveCustomRoleOptions = {
  /**
   * Which qualifier values are known. Without it, every qualified grant is
   * dropped as `unknown-qualifier`; `getPermDock` checks them against its
   * `QualifierSource` instead.
   */
  readonly qualifiers?: QualifierCheck;
};

/** The named scope a custom-role ceiling is keyed by. */
export type CeilingScope = string;

/**
 * The scope a custom role is held at: `scope` (a name or alias), the second
 * scope for the `team` input shape, else the first scope. `undefined` when the
 * policy does not declare it; such a role resolves to nothing.
 */
export function customRoleScope(
  role: Pick<CustomRole, "scope" | "team" | "shared">,
  scopes: readonly Scope[],
): CeilingScope | undefined {
  if (role.scope === "global") {
    return role.shared === true ? undefined : "global";
  }
  if (role.scope !== undefined) {
    return resolveScope(scopes, role.scope);
  }
  return resolveScope(scopes, role.team === undefined ? "tenant" : "team");
}

/** The instance of its scope a custom role is pinned to, if any. */
export function customRoleId(role: CustomRole): string | undefined {
  return role.scope === undefined ? role.team : role.id;
}

/**
 * A platform custom role: held through `principal.roles`, capped by the
 * assignable global roles.
 */
export function isGlobalCustomRole(role: CustomRole): boolean {
  return role.scope === "global";
}

/**
 * A shared custom role: defined once for every tenant, held on memberships of
 * its scope in any tenant.
 */
export function isSharedCustomRole(role: CustomRole): boolean {
  return role.shared === true;
}

function isCeilingScope(scope: Grant["scope"]): scope is CeilingScope {
  return typeof scope === "string";
}

/** Permission keys a declared role's allows reach, hosted grants included. */
export function roleAllowKeys(
  policy: Policy,
  name: string,
): ReadonlySet<string> {
  return new Set(
    grantList(policy)
      .filter((grant) => grant.effect === "allow" && soleRole(grant) === name)
      .map((grant) => grant.permission.key),
  );
}

function isAssignableRole(policy: Policy, name: string): boolean {
  const binding = policy.rolesByName.get(name);
  if (binding !== undefined) {
    return binding.assignable;
  }
  return findRole(policy.vocabulary?.roles, name)?.assignable === true;
}

/**
 * Every scope's ceiling, keyed by scope name (`global` for platform custom
 * roles): the code allows of declared `assignable` roles in that scope,
 * everything a custom role of the scope may ever reach. Hosted grants never
 * widen it. `assignable` narrows it to those role names
 * (`CustomRoleSource.assignable`).
 */
function computeCeilings(
  policy: Policy,
  assignable?: readonly string[],
): ReadonlyMap<CeilingScope, readonly Grant[]> {
  const allowed = assignable === undefined ? undefined : new Set(assignable);
  const byScope = new Map<CeilingScope, Grant[]>();
  for (const grant of grantList(policy)) {
    const name = soleRole(grant);
    if (
      grant.effect !== "allow" ||
      grant.hosted !== undefined ||
      !isCeilingScope(grant.scope) ||
      name === undefined ||
      !isAssignableRole(policy, name) ||
      (allowed !== undefined && !allowed.has(name))
    ) {
      continue;
    }
    const list = byScope.get(grant.scope) ?? [];
    list.push(grant);
    byScope.set(grant.scope, list);
  }
  return byScope;
}

function ceilings(
  policy: Policy,
  assignable?: readonly string[],
): ReadonlyMap<CeilingScope, readonly Grant[]> {
  return assignable === undefined
    ? policy.index.resolve.ceilings
    : computeCeilings(policy, assignable);
}

export function ceilingGrants(
  policy: Policy,
  scope: CeilingScope,
  assignable?: readonly string[],
): readonly Grant[] {
  return ceilings(policy, assignable).get(scope) ?? [];
}

function retarget(grant: Grant, grantee: RoleGrantee): Grant {
  // The policy and narrowed grants are deeply frozen. Only the new grant
  // and, for a compound grantee, its list need freezing.
  const others =
    !isReadonlyArray(grant.to) && grant.to.kind === "role"
      ? []
      : flattenGrantee(grant.to).filter((item) => item.kind !== "role");
  return Object.freeze({
    ...grant,
    to: others.length === 0 ? grantee : Object.freeze([grantee, ...others]),
    role: grantee.role,
    scope: grantee.scope,
  });
}

/**
 * The one resolver behind evaluation, snapshots and `validateCustomRole`.
 * Included roles' grants plus the role's own allows, minus its denies, all
 * intersected with the ceiling. An allow inherits the condition, approval and
 * limit of the declared grant it comes from: an included assignable role's
 * grant when there is one, otherwise every ceiling grant of that permission,
 * together with the denies of the roles those grants belong to.
 */
export function resolveCustomRole(
  policy: Policy,
  input: CustomRole,
  options: ResolveCustomRoleOptions = {},
): ResolvedCustomRole {
  const expanded = expandLeading(policy, input);
  const role =
    options.qualifiers === undefined
      ? expanded
      : (markQualifiers(policy, [expanded], options.qualifiers)[0] ?? expanded);
  const scope = customRoleScope(role, scopeList(policy.scopes));
  if (scope === undefined) {
    return freezeDeep({ grants: [], dropped: [], renamed: [] });
  }
  const index = policy.index.resolve;
  const ceilingOf = index.ceilingByKey.get(scope);
  const ceilingSet = index.ceilingSets.get(scope) ?? new Set<Grant>();
  const ceilingKeys = index.ceilingKeys.get(scope) ?? new Set<string>();
  const declared = declaredRoleNames(policy);
  const dropped: CustomRoleDrop[] = [];
  const renamed: CustomRoleRename[] = [];
  const seen = new Set<string>();
  const drop = (entry: CustomRoleDrop): void => {
    const id =
      "role" in entry
        ? `role:${entry.role}`
        : `${entry.reason}:${entry.permission}${entry.qualifier === undefined ? "" : `@${entry.qualifier}`}`;
    if (!seen.has(id)) {
      seen.add(id);
      dropped.push(entry);
    }
  };

  const included: Grant[] = [];
  const includedKeys = new Set<string>();
  const allowKeys = new Map<string, AllowLevels>();
  const denyKeys = new Set<string>();
  const allowAll = (key: string): void => {
    allowKeys.set(key, "all");
  };

  for (const name of Array.isArray(role.includes) ? role.includes : []) {
    if (typeof name !== "string" || !declared.has(name)) {
      drop({ role: String(name), reason: "unknown-role" });
      continue;
    }
    for (const grant of index.byRole.get(name) ?? []) {
      const key = grant.permission.key;
      if (grant.effect === "deny") {
        // Only denies of the role's own scope: RLS evaluates each scope's keys separately.
        if (grant.scope === scope) {
          included.push(grant);
        }
      } else if (ceilingSet.has(grant)) {
        included.push(grant);
        includedKeys.add(key);
      } else if (ceilingKeys.has(key)) {
        allowAll(key);
      } else {
        drop({ permission: key, reason: "outside-ceiling" });
      }
    }
  }

  const entries: readonly unknown[] = Array.isArray(role.grants)
    ? role.grants
    : [];
  for (const item of entries) {
    if (item === null || typeof item !== "object") {
      drop({ permission: String(item), reason: "unknown-permission" });
      continue;
    }
    // SAFETY: item is a non-null object checked above; every field stays unknown until checked.
    const entry = item as {
      readonly permission?: unknown;
      readonly effect?: unknown;
      readonly level?: unknown;
      readonly qualifier?: unknown;
    };
    const raw = entry.permission;
    const key = typeof raw === "string" ? currentKey(policy, raw) : undefined;
    if (key === undefined) {
      drop({ permission: String(raw), reason: "unknown-permission" });
      continue;
    }
    if (key !== raw) {
      renamed.push({ from: String(raw), to: key });
    }
    const effect = entry.effect ?? "allow";
    const extra = Object.keys(entry).some((name) => !GRANT_KEYS.has(name));
    const level = entry.level;
    const qualifier = entry.qualifier;
    if (
      extra ||
      (effect !== "allow" && effect !== "deny") ||
      (effect === "deny" && (level !== undefined || qualifier !== undefined)) ||
      (level !== undefined && qualifier !== undefined)
    ) {
      drop({ permission: key, reason: "condition-not-allowed" });
      // A malformed entry can only narrow: it still removes the permission.
      denyKeys.add(key);
      continue;
    }
    if (effect === "deny") {
      denyKeys.add(key);
      continue;
    }
    let narrowing: readonly [string, Narrowing] | undefined;
    if (qualifier !== undefined) {
      const leaf = findPermission(policy.permissions, key);
      const field =
        leaf?.kind === "instance"
          ? qualifierField(policy, leaf.resource)
          : undefined;
      // oxlint-disable-next-line typescript/no-base-to-string -- reports the rejected value as written
      const written = String(qualifier);
      if (field === undefined) {
        drop({
          permission: key,
          reason: "unknown-qualifier",
          qualifier: written,
        });
        // A qualifier the resource cannot take never falls back to the wider grant.
        denyKeys.add(key);
        continue;
      }
      if (
        typeof qualifier !== "string" ||
        !QUALIFIER_VALUE.test(qualifier) ||
        !isKnownQualifier(item)
      ) {
        // An unknown value reaches nothing; the role's other grants stay.
        drop({
          permission: key,
          reason: "unknown-qualifier",
          qualifier: written,
        });
        continue;
      }
      narrowing = [
        `q:${qualifier}`,
        { condition: qualifierCondition(field, qualifier), qualifier },
      ];
    }
    if (level !== undefined) {
      const leaf = findPermission(policy.permissions, key);
      const condition =
        typeof level === "string" && leaf?.kind === "instance"
          ? levelCondition(policy, leaf.resource, level)
          : undefined;
      if (condition === undefined || typeof level !== "string") {
        drop({
          permission: key,
          reason: "unknown-level",
          // oxlint-disable-next-line typescript/no-base-to-string -- reports the rejected value as written
          level: String(level),
        });
        // An unknown level never falls back to the wider grant.
        denyKeys.add(key);
        continue;
      }
      narrowing = [`l:${level}`, { condition, level }];
    }
    if (!ceilingKeys.has(key)) {
      drop({ permission: key, reason: "outside-ceiling" });
      continue;
    }
    const held = allowKeys.get(key);
    if (narrowing === undefined) {
      allowAll(key);
    } else if (held === undefined) {
      allowKeys.set(key, new Map([narrowing]));
    } else if (held !== "all") {
      held.set(...narrowing);
    }
  }

  const out = new Set<Grant>();
  for (const grant of included) {
    if (grant.effect === "deny" || !denyKeys.has(grant.permission.key)) {
      out.add(grant);
    }
  }
  for (const [key, levels] of allowKeys) {
    if (denyKeys.has(key) || includedKeys.has(key)) {
      continue;
    }
    const ceiling = ceilingOf?.get(key) ?? [];
    for (const grant of ceiling) {
      if (levels === "all") {
        out.add(grant);
        continue;
      }
      for (const narrowing of levels.values()) {
        out.add(narrowed(grant, narrowing));
      }
    }
    let sources: Set<string> | undefined;
    for (const grant of policy.index.grantsByKey.get(key) ?? []) {
      if (grant.effect !== "deny" || grant.hosted !== undefined) {
        continue;
      }
      sources ??= new Set(ceiling.map((item) => soleRole(item) ?? ""));
      if (sources.has(soleRole(grant) ?? "")) {
        out.add(grant);
      }
    }
  }
  if (out.size === 0) {
    return freezeDeep({ grants: [], dropped, renamed });
  }
  const grantee = freezeDeep<RoleGrantee>({
    kind: "role",
    role: role.name,
    scope,
  });
  return freezeDeep({
    grants: Object.freeze(Array.from(out, (grant) => retarget(grant, grantee))),
    dropped,
    renamed,
  });
}

export type ValidateCustomRoleOptions = {
  /**
   * The shared custom roles: a tenant role with one of their names is dropped
   * as `name-taken`.
   */
  readonly shared?: readonly CustomRole[];
  /** See `ResolveCustomRoleOptions.qualifiers`. */
  readonly qualifiers?: QualifierCheck;
};

export function validateCustomRole(
  policy: Policy,
  role: CustomRole,
  options: ValidateCustomRoleOptions = {},
): CustomRoleValidation {
  const taken =
    !isSharedCustomRole(role) &&
    !isGlobalCustomRole(role) &&
    (options.shared ?? []).some(
      (item) =>
        wellFormed(item) && isSharedCustomRole(item) && item.name === role.name,
    );
  if (taken) {
    return freezeDeep({
      ok: false,
      permissions: [],
      dropped: [{ role: role.name, reason: "name-taken" as const }],
      renamed: [],
    });
  }
  const resolved = resolveCustomRole(
    policy,
    role,
    options.qualifiers === undefined ? {} : { qualifiers: options.qualifiers },
  );
  const permissions = [
    ...new Set(
      resolved.grants
        .filter((grant) => grant.effect === "allow")
        .map((grant) => grant.permission.key),
    ),
  ].toSorted();
  return freezeDeep({
    ok: resolved.dropped.length === 0,
    permissions,
    dropped: resolved.dropped,
    renamed: resolved.renamed,
  });
}

/**
 * The outcome of one stored allow entry, `<permission>[@<level>]`, or
 * `<permission>@<qualifier>` on a resource that declares a qualifier.
 */
export type CustomRoleEntry =
  | {
      readonly ok: true;
      /** The current key, after a `renamed` key resolves. */
      readonly permission: string;
      readonly level?: string;
      readonly qualifier?: string;
    }
  | {
      readonly ok: false;
      readonly cause:
        | "unknown-permission"
        | "outside-ceiling"
        | "unknown-level"
        | "unknown-qualifier";
    };

/**
 * Checks one stored allow entry, `<permission>[@<level>]`, the way
 * `permdock_custom_role_entry_problem` does in SQL. `scope` defaults to the
 * first scope; its ceiling is the allows of that scope's assignable roles.
 */
export function parseCustomRoleEntry(
  policy: Policy,
  entry: string,
  options: {
    readonly scope?: string;
    /** The tenant the entry's qualifier is checked in. */
    readonly tenant?: string;
    readonly qualifiers?: QualifierCheck;
  } = {},
): CustomRoleEntry {
  const at = entry.indexOf("@");
  const raw = at === -1 ? entry : entry.slice(0, at);
  const suffix = at === -1 ? undefined : entry.slice(at + 1);
  const leaf = findPermission(
    policy.permissions,
    currentKey(policy, raw) ?? raw,
  );
  const qualified =
    suffix !== undefined &&
    leaf?.kind === "instance" &&
    qualifierField(policy, leaf.resource) !== undefined;
  const narrowing =
    suffix === undefined
      ? {}
      : qualified
        ? { qualifier: suffix }
        : { level: suffix };
  const checked = validateCustomRole(
    policy,
    {
      name: "entry",
      tenant: options.tenant ?? "entry",
      ...(options.scope === undefined ? {} : { scope: options.scope }),
      grants: [{ permission: raw, ...narrowing }],
    },
    options.qualifiers === undefined ? {} : { qualifiers: options.qualifiers },
  );
  const dropped = checked.dropped[0];
  if (dropped !== undefined) {
    const cause =
      dropped.reason === "unknown-level" ||
      dropped.reason === "unknown-qualifier" ||
      dropped.reason === "outside-ceiling"
        ? dropped.reason
        : "unknown-permission";
    return { ok: false, cause };
  }
  return { ok: true, permission: checked.renamed[0]?.to ?? raw, ...narrowing };
}

function wellFormed(role: CustomRole): boolean {
  if (
    role === null ||
    typeof role !== "object" ||
    typeof role.name !== "string"
  ) {
    return false;
  }
  if (role.shared !== undefined) {
    // A tenant, team or id on a shared role is a mistake, not a narrowing to trust.
    return (
      role.shared === true &&
      role.tenant === undefined &&
      role.team === undefined &&
      role.id === undefined &&
      (role.scope === undefined ||
        (typeof role.scope === "string" && role.scope !== "global"))
    );
  }
  if (role.scope === "global") {
    return (
      role.tenant === undefined &&
      role.team === undefined &&
      role.id === undefined
    );
  }
  return (
    typeof role.tenant === "string" &&
    (role.team === undefined || typeof role.team === "string") &&
    (role.scope === undefined || typeof role.scope === "string") &&
    (role.id === undefined || typeof role.id === "string")
  );
}

/**
 * The well-formed roles, without a tenant role that a shared role of the same
 * name shadows: the shared role is the one every tenant sees.
 */
function effectiveCustomRoles(
  roles: readonly CustomRole[],
): readonly CustomRole[] {
  const formed = roles.filter(wellFormed);
  const shared = new Set(
    formed.filter(isSharedCustomRole).map((role) => role.name),
  );
  return shared.size === 0
    ? formed
    : formed.filter(
        (role) =>
          isSharedCustomRole(role) ||
          isGlobalCustomRole(role) ||
          !shared.has(role.name),
      );
}

/**
 * One instance's custom roles, indexed once: the resolved grants by permission
 * key, the role names that are known, and the grants naming an undeclared
 * level. Built by `indexCustomRoles`; an instance holds it, so the lookups on a
 * decision never scan every role.
 */
export type CustomRoleLookup = CustomRoleNames & {
  readonly grants: readonly CustomGrant[];
  readonly unknownLevels: readonly UnknownLevel[];
  readonly unknownQualifiers: readonly UnknownQualifier[];
  readonly grantsByKey: ReadonlyMap<string, readonly CustomGrant[]>;
};

/**
 * The custom roles by name, and `expandRoleNames` answers by role-name list and
 * tenant.
 */
export type CustomRoleNames = {
  readonly rolesByName: ReadonlyMap<string, readonly CustomRole[]>;
  readonly expanded: WeakMap<
    readonly string[],
    Map<string | undefined, ExpandedRoleNames>
  >;
};

/** The names of `roles` visible to a tenant, without resolving any role. */
export function customRoleNames(roles: readonly CustomRole[]): CustomRoleNames {
  const rolesByName = new Map<string, CustomRole[]>();
  for (const role of effectiveCustomRoles(roles)) {
    const named = rolesByName.get(role.name) ?? [];
    named.push(role);
    rolesByName.set(role.name, named);
  }
  return { rolesByName, expanded: new WeakMap() };
}

export type ExpandedRoleNames = {
  readonly roles: readonly string[];
  readonly unknown: readonly string[];
};

/** Resolves each custom role once and indexes the result. */
export function indexCustomRoles(
  policy: Policy,
  roles: readonly CustomRole[],
): CustomRoleLookup {
  const declared = declaredRoleNames(policy);
  const grants: CustomGrant[] = [];
  const unknownLevels: UnknownLevel[] = [];
  const unknownQualifiers: UnknownQualifier[] = [];
  const grantsByKey = new Map<string, CustomGrant[]>();
  const rolesByName = new Map<string, CustomRole[]>();
  for (const role of effectiveCustomRoles(roles)) {
    const named = rolesByName.get(role.name) ?? [];
    named.push(role);
    rolesByName.set(role.name, named);
    if (declared.has(role.name)) {
      continue;
    }
    const resolved = resolveCustomRole(policy, role);
    for (const grant of resolved.grants) {
      const item = { grant, role };
      grants.push(item);
      const bucket = grantsByKey.get(grant.permission.key) ?? [];
      bucket.push(item);
      grantsByKey.set(grant.permission.key, bucket);
    }
    for (const entry of resolved.dropped) {
      if ("permission" in entry && entry.reason === "unknown-level") {
        unknownLevels.push({
          role: role.name,
          permission: entry.permission,
          level: entry.level ?? "",
        });
      }
      if ("permission" in entry && entry.reason === "unknown-qualifier") {
        unknownQualifiers.push({
          role: role.name,
          permission: entry.permission,
          qualifier: entry.qualifier ?? "",
        });
      }
    }
  }
  return {
    grants,
    unknownLevels,
    unknownQualifiers,
    grantsByKey,
    rolesByName,
    expanded: new WeakMap(),
  };
}

/** The custom grants of one permission key. */
export function customGrantsOfKey(
  lookup: CustomRoleLookup,
  key: string,
): readonly CustomGrant[] {
  return lookup.grantsByKey.get(key) ?? [];
}

/** Whether `name` is a custom role known in `tenant`, through the lookup. */
export function isKnownCustomRole(
  lookup: CustomRoleNames,
  name: string,
  tenant: string | undefined,
): boolean {
  return (lookup.rolesByName.get(name) ?? []).some(
    (item) =>
      isGlobalCustomRole(item) ||
      (tenant !== undefined && customRoleOf(item, tenant)),
  );
}

/**
 * A custom role grant whose `level` its resource does not declare, so it grants
 * nothing.
 */
export type UnknownLevel = {
  readonly role: string;
  readonly permission: string;
  readonly level: string;
};

/**
 * A custom role grant whose `qualifier` the `QualifierSource` does not know, or
 * whose resource declares none, so it grants nothing.
 */
export type UnknownQualifier = {
  readonly role: string;
  readonly permission: string;
  readonly qualifier: string;
};

/** The grants of `roles` that name a level their resource does not declare. */
export function unknownLevelsFor(
  policy: Policy,
  roles: readonly CustomRole[],
): readonly UnknownLevel[] {
  const declared = declaredRoleNames(policy);
  const out: UnknownLevel[] = [];
  for (const role of effectiveCustomRoles(roles)) {
    if (declared.has(role.name)) {
      continue;
    }
    for (const entry of resolveCustomRole(policy, role).dropped) {
      if ("permission" in entry && entry.reason === "unknown-level") {
        out.push({
          role: role.name,
          permission: entry.permission,
          level: entry.level ?? "",
        });
      }
    }
  }
  return out;
}

/**
 * Every custom role's resolved grants, once per instance. Malformed roles
 * resolve to nothing.
 */
export function customGrantsFor(
  policy: Policy,
  roles: readonly CustomRole[],
): readonly CustomGrant[] {
  const declared = declaredRoleNames(policy);
  const out: CustomGrant[] = [];
  for (const role of effectiveCustomRoles(roles)) {
    if (declared.has(role.name)) {
      continue;
    }
    for (const grant of resolveCustomRole(policy, role).grants) {
      out.push({ grant, role });
    }
  }
  return out;
}

/**
 * The well-formed custom roles held on memberships: tenant and shared, not
 * platform. A declared role name is never one, and a shared role shadows a
 * tenant role of the same name.
 */
export function tenantCustomRoles(
  policy: Policy,
  roles: readonly CustomRole[],
): readonly CustomRole[] {
  const declared = declaredRoleNames(policy);
  return effectiveCustomRoles(roles).filter(
    (role) => !isGlobalCustomRole(role) && !declared.has(role.name),
  );
}

/**
 * Whether a custom role held on memberships belongs to `tenant`: its own, or
 * shared by every tenant.
 */
export function customRoleOf(role: CustomRole, tenant: string): boolean {
  return isSharedCustomRole(role) || sameId(role.tenant, tenant);
}

/**
 * A membership at the role's scope, inside its tenant (and instance, when
 * pinned), naming it. A shared role is held at its scope in any tenant.
 */
export function holdsCustomRole(
  membership: Membership,
  role: CustomRole,
  scopes: readonly Scope[],
): boolean {
  if (isGlobalCustomRole(role) || !wellFormed(role)) {
    return false;
  }
  const scope = customRoleScope(role, scopes);
  const id = customRoleId(role);
  const owner = customRoleOwnerOf(membership, scopes);
  return (
    scope !== undefined &&
    membership.scope === scope &&
    (isSharedCustomRole(role)
      ? owner !== undefined
      : sameId(owner, role.tenant)) &&
    (id === undefined || sameId(membership.id, id)) &&
    membership.roles.includes(role.name)
  );
}

/** Whether `principal.roles` names the platform custom role. */
export function holdsGlobalCustomRole(
  roles: readonly string[] | undefined,
  role: CustomRole,
): boolean {
  return isGlobalCustomRole(role) && (roles ?? []).includes(role.name);
}

/**
 * A tenant's custom role inside that tenant, a shared role in any tenant, or a
 * platform custom role anywhere.
 */
export function isCustomRoleName(
  name: string,
  roles: readonly CustomRole[],
  tenant: string | undefined,
): boolean {
  // A shared role shadows a tenant role by the same name, so it cannot
  // change whether that name is known in the tenant.
  return roles.some(
    (item) =>
      wellFormed(item) &&
      item.name === name &&
      (isGlobalCustomRole(item) ||
        (tenant !== undefined && customRoleOf(item, tenant))),
  );
}

/**
 * The compact JWT form of custom roles for the `memberships[].grants` claim RLS
 * reads in `jwt` mode: role name to entries, where `key` allows, `-key` denies
 * and `@role` includes. Put a team custom role on its team membership. Pass
 * `policy` to write keys stored under a former name as the current key; a role
 * with a `leading` qualifier needs it, and claims nothing without it.
 */
export function customRoleClaim(
  roles: readonly CustomRole[],
  policy?: Policy,
): Readonly<Record<string, readonly string[]>> {
  const keyOf = (raw: string): string =>
    policy === undefined ? raw : (currentKey(policy, raw) ?? raw);
  const claim: Record<string, string[]> = {};
  for (const original of roles) {
    if (!wellFormed(original) || isForbiddenKey(original.name)) {
      continue;
    }
    if (original.leading !== undefined && policy === undefined) {
      // Without the policy the leading qualifier cannot be written onto its grants,
      // and an unqualified claim would reach every value.
      claim[original.name] = [];
      continue;
    }
    const role =
      policy === undefined ? original : expandLeading(policy, original);
    const entries = claim[role.name] ?? [];
    const includes: readonly string[] = Array.isArray(role.includes)
      ? role.includes
      : [];
    const grants: readonly CustomRoleGrant[] = Array.isArray(role.grants)
      ? role.grants
      : [];
    for (const name of includes) {
      entries.push(`@${name}`);
    }
    for (const grant of grants) {
      if (grant.effect === "deny") {
        entries.push(`-${keyOf(grant.permission)}`);
        continue;
      }
      const level = grant.level;
      const qualifier = grant.qualifier;
      entries.push(
        typeof level === "string" && level !== ""
          ? `${keyOf(grant.permission)}@${level}`
          : typeof qualifier === "string" && qualifier !== ""
            ? `${keyOf(grant.permission)}@${qualifier}`
            : keyOf(grant.permission),
      );
    }
    claim[role.name] = entries;
  }
  return freezeDeep(claim);
}

/**
 * The `memberships` claim RLS reads in `jwt` mode: each membership canonical,
 * with the custom roles it holds as the compact `grants` map. Pass `policy` for
 * roles with a `leading` qualifier; without it they claim nothing.
 */
export function membershipsClaim(
  memberships: readonly Membership[],
  customRoles: readonly CustomRole[],
  scopes: readonly Scope[],
  policy?: Policy,
): readonly Readonly<Record<string, unknown>>[] {
  const claim: Readonly<Record<string, unknown>>[] = [];
  const effective = effectiveCustomRoles(customRoles);
  for (const membership of normalizeMemberships(memberships, scopes)) {
    const held = effective.filter((role) =>
      holdsCustomRole(membership, role, scopes),
    );
    claim.push(
      held.length === 0
        ? membership
        : Object.assign({}, membership, {
            grants: customRoleClaim(held, policy),
          }),
    );
  }
  return claim;
}
