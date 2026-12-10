import type { Condition } from "../conditions/ast.ts";
import type { Permission } from "./permission-types.ts";
import type { CustomRoleGrant } from "./subject.ts";

import { DEFAULT_RELATION_DEPTH, MAX_RELATION_DEPTH } from "./grantee.ts";

/**
 * How a record's owner relates to the person looking at it: the same manager
 * (`peer`), the viewer's manager (`manager`), a person who reports to the
 * viewer (`subordinate`), or a shared `team`, `department`, `branch` or
 * `company`.
 */
export const RELATIONSHIPS = [
  "peer",
  "manager",
  "subordinate",
  "team",
  "department",
  "branch",
  "company",
] as const;

export type Relationship = (typeof RELATIONSHIPS)[number];

/**
 * How one relationship reaches a record.
 *
 * - `{ scope, field }`: the viewer holds a membership in the declared scope
 *   instance the row's `field` names (a team, department or branch scope).
 *   Compiles to the scope's membership SQL.
 * - `{ claim, field? }`: the row's `field` (default the owner field) is one of
 *   the ids in the viewer's claim array, such as `peer_ids`. The claim is
 *   written by the identity provider or the access token hook.
 * - `{ resource, relation, link, field, depth? }`: the viewer holds `relation` on
 *   the `resource` row the record's `link` reaches, or on an ancestor within
 *   `depth` parent hops (the resource must parent itself). It is the manager
 *   chain `relation(…, { through: [link], depth })` walks, and compiles to the
 *   closure table.
 * - `true`: every record of the tenant. Only `company` takes it.
 */
export type RelationshipBinding =
  | { readonly scope: string; readonly field: string }
  | { readonly claim: string; readonly field?: string }
  | {
      readonly resource: string;
      readonly relation: string;
      /** A link the row's resource declares in `links`, to `resource`. */
      readonly link: string;
      /** The row field the link reads; the same as the link's `field`. */
      readonly field: string;
      readonly depth?: number;
    }
  | true;

export type RelationshipLevelsInput = {
  /** The row field that holds the owner's principal id. */
  readonly owner: string;
  readonly relationships: Readonly<
    Partial<Record<Relationship, RelationshipBinding>>
  >;
  /**
   * `true` (the default) adds a level `unowned` for rows whose owner is null,
   * which a holder of any relationship level reaches, as in SAP Business One: a
   * record with no owner is unrestricted.
   */
  readonly unowned?: boolean;
};

/** A resource's `levels`, each a condition, in a fixed order. */
export type RelationshipLevels = {
  readonly levels: Readonly<
    Record<string, Condition | Readonly<Record<string, never>>>
  >;
  /** The relationships that were declared, in `RELATIONSHIPS` order. */
  readonly declared: readonly Relationship[];
  readonly unowned: boolean;
};

export type RecordAccess = "none" | "read" | "full";

const NAME = /^[a-z][a-z0-9_]*$/u;

function bindingCondition(
  name: Relationship,
  binding: RelationshipBinding,
  owner: string,
): Condition | Readonly<Record<string, never>> {
  if (binding === true) {
    if (name !== "company") {
      throw new Error(
        `PermDock: relationshipLevels(): '${name}' needs a scope, a claim or a resource binding; only company takes true`,
      );
    }
    // An empty level adds no condition: the whole tenant, as `all: {}` does.
    return {};
  }
  if ("scope" in binding) {
    return {
      op: "memberOf",
      scope: binding.scope,
      field: binding.field,
      roles: [],
    };
  }
  if ("claim" in binding) {
    return {
      op: "in",
      field: binding.field ?? owner,
      value: { ref: `principal.claims.${binding.claim}` },
    };
  }
  const depth = binding.depth ?? DEFAULT_RELATION_DEPTH;
  if (!Number.isInteger(depth) || depth < 0 || depth > MAX_RELATION_DEPTH) {
    throw new Error(
      `PermDock: relationshipLevels(): ${name} depth must be a whole number from 0 to ${MAX_RELATION_DEPTH}, got ${String(binding.depth)}`,
    );
  }
  return {
    op: "related",
    resource: binding.resource,
    relation: binding.relation,
    field: binding.field,
    depth,
    hops: [{ link: binding.link, resource: binding.resource }],
  };
}

/**
 * Builds the `levels` of a resource from the way its owner relates to the
 * viewer: `own`, one level per declared relationship, and `unowned`. Pass the
 * result as `resource(…, { levels: relationshipLevels(…).levels })`. Every
 * level is a portable condition, so `can`, `where()` and the generated RLS use
 * one definition.
 */
export function relationshipLevels(
  input: RelationshipLevelsInput,
): RelationshipLevels {
  if (typeof input.owner !== "string" || input.owner === "") {
    throw new Error("PermDock: relationshipLevels() needs an owner field");
  }
  const levels: Record<string, Condition | Readonly<Record<string, never>>> = {
    own: { op: "eq", field: input.owner, value: { ref: "principal.id" } },
  };
  const declared: Relationship[] = [];
  for (const name of RELATIONSHIPS) {
    const binding = input.relationships[name];
    if (binding === undefined) {
      continue;
    }
    declared.push(name);
    levels[name] = bindingCondition(name, binding, input.owner);
  }
  for (const key of Object.keys(input.relationships)) {
    if (!RELATIONSHIPS.some((name) => name === key)) {
      throw new Error(
        `PermDock: relationshipLevels(): unknown relationship '${key}'; use ${RELATIONSHIPS.join(", ")}`,
      );
    }
  }
  const unowned = input.unowned !== false;
  if (unowned) {
    levels["unowned"] = { op: "isNull", field: input.owner, value: true };
  }
  for (const name of Object.keys(levels)) {
    if (!NAME.test(name)) {
      throw new Error(`PermDock: relationshipLevels(): bad level '${name}'`);
    }
  }
  return Object.freeze({
    levels: Object.freeze(levels),
    declared: Object.freeze(declared),
    unowned,
  });
}

export type RelationshipGrantsInput = {
  readonly levels: RelationshipLevels;
  /** Permissions a `read` access grants. */
  readonly read: readonly Permission[];
  /** Further permissions `full` access adds to `read`. */
  readonly write: readonly Permission[];
  /**
   * Access per level: `own` or a declared relationship. A missing entry is
   * `none`, as in SAP Business One.
   */
  readonly access: Readonly<Record<string, RecordAccess>>;
};

/**
 * The custom-role grants a table of access levels stands for: `read` grants the
 * `read` permissions at the level, `full` grants `read` and `write`, `none`
 * grants nothing. When the levels declare `unowned`, the unowned level gets the
 * widest access any level has. A name that is not `own` or a declared
 * relationship throws, so a typo never widens a role.
 */
export function relationshipGrants(
  input: RelationshipGrantsInput,
): readonly CustomRoleGrant[] {
  const known = new Set(["own", ...input.levels.declared]);
  const grants: CustomRoleGrant[] = [];
  let widest: RecordAccess = "none";
  for (const [level, access] of Object.entries(input.access)) {
    if (!known.has(level)) {
      throw new Error(
        `PermDock: relationshipGrants(): '${level}' is not own or a declared relationship`,
      );
    }
    if (access !== "none" && access !== "read" && access !== "full") {
      throw new Error(
        `PermDock: relationshipGrants(): access for '${level}' must be none, read or full`,
      );
    }
    widest = wider(widest, access);
    grants.push(...grantsAt(level, access, input));
  }
  if (input.levels.unowned && widest !== "none") {
    grants.push(...grantsAt("unowned", widest, input));
  }
  return grants;
}

function wider(a: RecordAccess, b: RecordAccess): RecordAccess {
  const rank = { none: 0, read: 1, full: 2 } as const;
  return rank[b] > rank[a] ? b : a;
}

function grantsAt(
  level: string,
  access: RecordAccess,
  input: RelationshipGrantsInput,
): readonly CustomRoleGrant[] {
  if (access === "none") {
    return [];
  }
  const permissions =
    access === "read" ? input.read : [...input.read, ...input.write];
  return permissions.map((permission) => ({
    permission: permission.key,
    level,
  }));
}
