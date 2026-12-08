import type {
  GranteeInput,
  GrantOptions,
  Permission,
  Policy,
  Principal,
  ResourceInit,
  Role,
  Subject,
} from "permdock";
import type {
  RlsCommandPermissions,
  RlsCondition,
  RlsConditions,
  RlsPolicy,
  RlsPolicyInput,
} from "permdock/rls";

import {
  allow,
  anyone,
  authenticated,
  definePermissions,
  definePolicy,
  defineRoles,
  deny,
  findPermission,
  getPermDockSync,
  isRole,
  listPermissions,
  resource,
} from "permdock";
import { resourceSchemaFromJson } from "permdock/catalog";
import {
  ownerOnly,
  publicReadTenantWrite,
  rlsPolicies,
  softDeleteTenant,
  storageTenantFolder,
  tenantMember,
  tenantRole,
} from "permdock/rls";

import type {
  Definition,
  Diagnostic,
  GrantDefinition,
  HandWrittenDefinition,
  Locator,
  PersonaDefinition,
  PolicyDefinition,
  PresetDefinition,
  ResourceDefinition,
} from "./definition";
import type { JsonPath } from "./json";

function messageOf(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/^PermDock: /u, "");
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Lets an object through as grant options. `allow` and `deny` check the shape
 * at run time and throw on what they cannot read, which is the diagnostic the
 * playground shows; the static type only describes what a typed policy file
 * would hold.
 */
function isGrantOptions(value: unknown): value is GrantOptions<unknown> {
  return isRecord(value);
}

function jsonSchemaOf(spec: ResourceDefinition): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  const required: string[] = [];
  for (const [name, type] of Object.entries(spec.fields)) {
    const nullable = type.endsWith("?");
    const base = nullable ? type.slice(0, -1) : type;
    properties[name] = nullable ? { type: [base, "null"] } : { type: base };
    required.push(name);
  }
  return { type: "object", properties, required };
}

function resourceOf(spec: ResourceDefinition): ResourceInit {
  const schema = resourceSchemaFromJson(jsonSchemaOf(spec));
  if (schema === undefined) {
    throw new Error("the fields do not form a row schema");
  }
  return resource(schema, {
    ...(spec.id === undefined ? {} : { id: spec.id }),
    actions: spec.actions ?? [],
    collection: spec.collection ?? [],
    ...(spec.tenant === undefined
      ? {}
      : {
          relations: {
            [spec.tenant.scope]: {
              field: spec.tenant.field,
              memberOf: spec.tenant.scope,
            },
          },
        }),
  });
}

/**
 * The grantees of one entry. A list gives one grant per entry, as separate
 * `allow` calls would; an array passed to `allow`'s `to` would instead require
 * every role at once.
 */
function granteesOf(
  grant: GrantDefinition,
  roles: Readonly<Record<string, Role>>,
): GranteeInput[] {
  const names = typeof grant.to === "string" ? [grant.to] : grant.to;
  return names.map((name) => {
    if (name === "authenticated") {
      return authenticated();
    }
    if (name === "anyone") {
      return anyone();
    }
    const role = Object.hasOwn(roles, name) ? roles[name] : undefined;
    if (role === undefined) {
      throw new Error(
        `to names ${JSON.stringify(name)}, which is not a role; use a role name, "authenticated" or "anyone".`,
      );
    }
    return role;
  });
}

type Grants = ReturnType<typeof allow>;

function grantsOf(
  grant: GrantDefinition,
  permission: Permission,
  roles: Readonly<Record<string, Role>>,
): Grants[] {
  return granteesOf(grant, roles).map((to) => {
    const options = {
      to,
      ...(grant.where === undefined ? {} : { where: grant.where }),
      ...(grant.check === undefined ? {} : { check: grant.check }),
    };
    if (!isGrantOptions(options)) {
      throw new Error("a grant's options must be an object");
    }
    return grant.allow === undefined
      ? deny(permission, options)
      : allow(permission, options);
  });
}

export type BuiltPolicy =
  | {
      readonly ok: true;
      readonly policy: Policy;
      readonly keys: readonly string[];
    }
  | { readonly ok: false; readonly diagnostics: readonly Diagnostic[] };

type Step<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly diagnostics: readonly Diagnostic[] };

function vocabularyOf(
  definition: Definition,
  locate: Locator,
): Step<{
  readonly permissions: ReturnType<typeof definePermissions>;
  readonly roles: Readonly<Record<string, Role>>;
}> {
  const diagnostics: Diagnostic[] = [];
  const tree: Record<string, ResourceInit> = {};
  for (const [name, spec] of Object.entries(definition.resources)) {
    try {
      tree[name] = resourceOf(spec);
    } catch (error) {
      diagnostics.push(
        locate(["resources", name], "permdock", messageOf(error)),
      );
    }
  }
  if (diagnostics.length > 0) {
    return { ok: false, diagnostics };
  }
  try {
    const permissions = definePermissions(tree);
    const built = defineRoles(
      Object.fromEntries(
        Object.entries(definition.roles ?? {}).map(([name, spec]) => [
          name,
          spec.on === undefined ? {} : { on: spec.on, assignable: true },
        ]),
      ),
    );
    const roles: Record<string, Role> = {};
    for (const [name, role] of Object.entries(built)) {
      if (isRole(role)) {
        roles[name] = role;
      }
    }
    return { ok: true, value: { permissions, roles } };
  } catch (error) {
    return {
      ok: false,
      diagnostics: [locate([], "permdock", messageOf(error))],
    };
  }
}

/**
 * Builds the policy with PermDock's own builders, one call per resource and
 * grant, so an error points at the entry that caused it.
 */
export function buildPolicy(
  definition: Definition,
  locate: Locator,
): BuiltPolicy {
  const vocabulary = vocabularyOf(definition, locate);
  if (!vocabulary.ok) {
    return vocabulary;
  }
  const { permissions, roles } = vocabulary.value;
  const diagnostics: Diagnostic[] = [];
  const grants: Grants[] = [];
  for (const [index, grant] of definition.grants.entries()) {
    const permissionKey = grant.allow ?? grant.deny ?? "";
    const permission = findPermission(permissions, permissionKey);
    if (permission === undefined) {
      diagnostics.push(
        locate(
          ["grants", index, grant.allow === undefined ? "deny" : "allow"],
          "permdock",
          `${permissionKey} is not a permission of the resources above.`,
        ),
      );
      continue;
    }
    try {
      grants.push(...grantsOf(grant, permission, roles));
    } catch (error) {
      diagnostics.push(locate(["grants", index], "permdock", messageOf(error)));
    }
  }
  if (diagnostics.length > 0) {
    return { ok: false, diagnostics };
  }
  try {
    const policy = definePolicy(
      { permissions, roles },
      {
        ...(definition.scopes === undefined
          ? {}
          : { scopes: definition.scopes }),
        grants: grants.flat(),
        subject: (user: Principal) => user,
      },
    );
    return {
      ok: true,
      policy,
      keys: listPermissions(policy.vocabulary.permissions).map(
        (leaf) => leaf.key,
      ),
    };
  } catch (error) {
    return {
      ok: false,
      diagnostics: [locate(["grants"], "permdock", messageOf(error))],
    };
  }
}

/** A clause error with the path of the clause node that caused it. */
class ClauseError extends Error {
  public readonly path: JsonPath;
  public constructor(path: JsonPath, message: string) {
    super(message);
    this.path = path;
  }
}

type Row = RlsConditions<Record<string, unknown>>;
type PermissionOf = (key: string, path: JsonPath) => Permission;
type Literal = string | number | boolean;

function isLiteral(value: unknown): value is Literal {
  return (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  );
}

function text(value: unknown, path: JsonPath, what: string): string {
  if (typeof value !== "string") {
    throw new ClauseError(path, `${what} must be a string.`);
  }
  return value;
}

function args(value: unknown, path: JsonPath, op: string): readonly unknown[] {
  if (!Array.isArray(value) || value.length < 2 || value.length > 3) {
    throw new ClauseError(path, `${op} takes [column, value].`);
  }
  return value;
}

function literal(value: unknown, path: JsonPath): Literal {
  if (!isLiteral(value)) {
    throw new ClauseError(path, "A value is a string, a number or a boolean.");
  }
  return value;
}

/**
 * Builds a nested clause; passed in so the operator table needs no forward
 * reference.
 */
type Recurse = (node: unknown, path: JsonPath) => RlsCondition;

type Clause = (
  value: unknown,
  at: JsonPath,
  row: Row,
  permissionOf: PermissionOf,
  recurse: Recurse,
) => RlsCondition;

function compare(op: "eq" | "neq" | "gt" | "gte" | "lt" | "lte"): Clause {
  return (value, at, row) => {
    const [column, operand] = args(value, at, op);
    return row[op](
      text(column, [...at, 0], "The column"),
      literal(operand, [...at, 1]),
    );
  };
}

function columnOnly(op: "isNull" | "isNotNull" | "isUser"): Clause {
  return (value, at, row) => row[op](text(value, at, "The column"));
}

function compound(op: "and" | "or"): Clause {
  return (value, at, row, _permissionOf, recurse) => {
    if (!Array.isArray(value) || value.length === 0) {
      throw new ClauseError(at, `${op} takes a non-empty list of clauses.`);
    }
    const parts = value.map((item: unknown, index) =>
      recurse(item, [...at, index]),
    );
    return op === "and" ? row.and(...parts) : row.or(...parts);
  };
}

const CLAUSES: Readonly<Record<string, Clause>> = {
  and: compound("and"),
  or: compound("or"),
  not: (value, at, row, _permissionOf, recurse) => row.not(recurse(value, at)),
  eq: compare("eq"),
  neq: compare("neq"),
  gt: compare("gt"),
  gte: compare("gte"),
  lt: compare("lt"),
  lte: compare("lte"),
  oneOf: (value, at, row) => {
    const [column, operand] = args(value, at, "oneOf");
    if (!Array.isArray(operand)) {
      throw new ClauseError([...at, 1], "oneOf takes [column, [values]].");
    }
    return row.oneOf(
      text(column, [...at, 0], "The column"),
      operand.map((item: unknown, index) => literal(item, [...at, 1, index])),
    );
  },
  isNull: columnOnly("isNull"),
  isNotNull: columnOnly("isNotNull"),
  isUser: columnOnly("isUser"),
  member: (value, at, row) => {
    if (!Array.isArray(value)) {
      return row.member(text(value, at, "The column"));
    }
    const [column, scope] = args(value, at, "member");
    return row.member(text(column, [...at, 0], "The column"), {
      scope: text(scope, [...at, 1], "The scope"),
    });
  },
  permitted: (value, at, row, permissionOf) => {
    const [column, permission, scope] = args(value, at, "permitted");
    return row.permitted(
      text(column, [...at, 0], "The column"),
      permissionOf(text(permission, [...at, 1], "The permission"), [...at, 1]),
      scope === undefined
        ? {}
        : { scope: text(scope, [...at, 2], "The scope") },
    );
  },
  has: (value, at, row, permissionOf) =>
    row.has(permissionOf(text(value, at, "The permission"), at)),
  always: (value, at, row) => {
    if (value !== true) {
      throw new ClauseError(at, "always takes true.");
    }
    return row.always();
  },
};

/**
 * Turns one clause node into a call on the builder's row object. The node is
 * data: `{ "eq": ["status", "draft"] }` calls `row.eq("status", "draft")`.
 */
function clauseOf(
  node: unknown,
  path: JsonPath,
  row: Row,
  permissionOf: PermissionOf,
): RlsCondition {
  if (!isRecord(node)) {
    throw new ClauseError(
      path,
      'A clause is an object with one operator, such as { "eq": ["status", "draft"] }.',
    );
  }
  const entries = Object.entries(node);
  const [entry] = entries;
  if (entry === undefined || entries.length !== 1) {
    throw new ClauseError(path, "A clause has exactly one operator.");
  }
  const [op, value] = entry;
  const at: JsonPath = [...path, op];
  const clause = Object.hasOwn(CLAUSES, op) ? CLAUSES[op] : undefined;
  if (clause === undefined) {
    throw new ClauseError(
      at,
      `Unknown operator ${JSON.stringify(op)}. Use ${Object.keys(CLAUSES).join(", ")}.`,
    );
  }
  try {
    return clause(value, at, row, permissionOf, (child, childPath) =>
      clauseOf(child, childPath, row, permissionOf),
    );
  } catch (error) {
    if (error instanceof ClauseError) {
      throw error;
    }
    throw new ClauseError(at, messageOf(error));
  }
}

type Builder = ReturnType<typeof rlsPolicies>;

/**
 * The definition checked the `schema.table` shape; the builder's type spells it
 * out.
 */
function qualified(table: string): `${string}.${string}` {
  const dot = table.indexOf(".");
  if (dot <= 0) {
    throw new Error(`table '${table}' must name its schema`);
  }
  return `${table.slice(0, dot)}.${table.slice(dot + 1)}`;
}

function commandPermissions(
  spec: Readonly<Record<string, string | undefined>>,
  path: JsonPath,
  permissionOf: PermissionOf,
): RlsCommandPermissions {
  const out: Record<string, Permission> = {};
  for (const [command, permissionKey] of Object.entries(spec)) {
    if (permissionKey !== undefined) {
      out[command] = permissionOf(permissionKey, [
        ...path,
        "permissions",
        command,
      ]);
    }
  }
  return out;
}

function scopeOf(spec: { readonly scope?: string | undefined }): {
  scope?: string;
} {
  return spec.scope === undefined ? {} : { scope: spec.scope };
}

function presetPolicies(
  rls: Builder,
  spec: PresetDefinition,
  path: JsonPath,
  permissionOf: PermissionOf,
): readonly RlsPolicy[] {
  switch (spec.preset) {
    case "ownerOnly":
      return ownerOnly(rls, qualified(spec.table), {
        column: spec.column,
        ...(spec.commands === undefined ? {} : { commands: spec.commands }),
      });
    case "tenantMember":
      return tenantMember(rls, qualified(spec.table), {
        column: spec.column,
        ...scopeOf(spec),
        ...(spec.commands === undefined ? {} : { commands: spec.commands }),
      });
    case "tenantRole":
      return tenantRole(rls, qualified(spec.table), {
        column: spec.column,
        ...scopeOf(spec),
        permissions: commandPermissions(spec.permissions, path, permissionOf),
      });
    case "publicReadTenantWrite":
      return publicReadTenantWrite(rls, qualified(spec.table), {
        column: spec.column,
        ...scopeOf(spec),
        permissions: commandPermissions(spec.permissions, path, permissionOf),
      });
    case "softDeleteTenant":
      return softDeleteTenant(rls, qualified(spec.table), {
        column: spec.column,
        ...scopeOf(spec),
        ...(spec.deletedAt === undefined ? {} : { deletedAt: spec.deletedAt }),
        permissions: commandPermissions(spec.permissions, path, permissionOf),
      });
    case "storageTenantFolder":
      return storageTenantFolder(rls, {
        bucket: spec.bucket,
        ...scopeOf(spec),
        permissions: commandPermissions(spec.permissions, path, permissionOf),
      });
    default: {
      const unknown: never = spec;
      throw new Error(`unknown preset ${String(unknown)}`);
    }
  }
}

/**
 * Lets a hand-written entry through as builder input whatever clauses it has.
 * The builder checks at run time which clauses each command takes, and that
 * check is the diagnostic the playground shows; the static type would reject
 * the entry before the check could run.
 */
function isPolicyInput(
  value: Readonly<Record<string, unknown>>,
): value is RlsPolicyInput<Record<string, unknown>> {
  return (
    typeof value["name"] === "string" && typeof value["command"] === "string"
  );
}

function handWritten(
  rls: Builder,
  spec: HandWrittenDefinition,
  path: JsonPath,
  permissionOf: PermissionOf,
): RlsPolicy {
  const clause =
    (part: "using" | "check") =>
    (row: Row): RlsCondition =>
      clauseOf(spec[part], [...path, part], row, permissionOf);
  const input = {
    name: spec.name,
    command: spec.command,
    ...(spec.as === undefined ? {} : { as: spec.as }),
    ...(spec.to === undefined ? {} : { to: spec.to }),
    ...(spec.using === undefined ? {} : { using: clause("using") }),
    ...(spec.check === undefined ? {} : { check: clause("check") }),
  };
  if (!isPolicyInput(input)) {
    throw new Error("a policy needs a name and a command");
  }
  return rls.policy(qualified(spec.table), input);
}

function isPreset(spec: PolicyDefinition): spec is PresetDefinition {
  return "preset" in spec;
}

export type BuiltRls = {
  readonly policies: readonly RlsPolicy[];
  readonly sql: string;
  readonly diagnostics: readonly Diagnostic[];
};

function builderOf(definition: Definition): Builder {
  const options = definition.rls ?? {};
  return rlsPolicies({
    ...(options.scope === undefined ? {} : { scope: options.scope }),
    ...(options.user === undefined ? {} : { user: options.user }),
    ...(options.idSet === undefined ? {} : { idSet: options.idSet }),
  });
}

/**
 * The hand-written policies, built with `permdock/rls`. Each entry is built on
 * its own so one bad clause does not hide the others.
 */
export function buildHandWritten(
  definition: Definition,
  policy: Policy,
  locate: Locator,
): BuiltRls {
  let rls: Builder;
  try {
    rls = builderOf(definition);
  } catch (error) {
    return {
      policies: [],
      sql: "",
      diagnostics: [locate(["rls"], "rls", messageOf(error))],
    };
  }
  const permissionOf: PermissionOf = (permissionKey, path) => {
    const found = findPermission(policy.vocabulary.permissions, permissionKey);
    if (found === undefined) {
      throw new ClauseError(
        path,
        `${permissionKey} is not a permission of the resources above.`,
      );
    }
    return found;
  };
  const diagnostics: Diagnostic[] = [];
  const policies: RlsPolicy[] = [];
  for (const [index, spec] of (definition.policies ?? []).entries()) {
    const path: JsonPath = ["policies", index];
    try {
      policies.push(
        ...(isPreset(spec)
          ? presetPolicies(rls, spec, path, permissionOf)
          : [handWritten(rls, spec, path, permissionOf)]),
      );
    } catch (error) {
      diagnostics.push(
        locate(
          error instanceof ClauseError ? error.path : path,
          "rls",
          messageOf(error),
        ),
      );
    }
  }
  if (diagnostics.length > 0) {
    return { policies, sql: "", diagnostics };
  }
  try {
    return { policies, sql: rls.sql(policies), diagnostics };
  } catch (error) {
    return {
      policies,
      sql: "",
      diagnostics: [locate(["policies"], "rls", messageOf(error))],
    };
  }
}

export type AccessCell = "granted" | "denied";

export type AccessRow = {
  readonly permission: string;
  readonly row: string;
  readonly cells: Readonly<Record<string, AccessCell>>;
};

export type AccessMatrix = {
  readonly personas: readonly string[];
  readonly rows: readonly AccessRow[];
  readonly diagnostics: readonly Diagnostic[];
};

/** The subject `permdock rls verify` builds from a persona (`fixtureSubject`). */
function subjectOf(persona: PersonaDefinition): Subject | null {
  if (persona === "anonymous") {
    return null;
  }
  return {
    principal: {
      id: persona.id,
      roles: persona.roles ?? [],
      ...(persona.tenant === undefined ? {} : { tenant: persona.tenant }),
      memberships: persona.memberships ?? [],
    },
    context: {},
  };
}

function rowLabel(definition: Definition, resourceName: string): string {
  const row = definition.rows[resourceName];
  if (row === undefined) {
    return "no row";
  }
  const idField = definition.resources[resourceName]?.id ?? "id";
  const value = row[idField];
  return value === undefined || value === null ? "row" : String(value);
}

/**
 * Each persona's in-process answer for every permission on the resource's
 * sample row, from `can` on a PermDock instance, the call `permdock rls verify`
 * makes for its personas before it asks the database. The subject is in memory,
 * so the synchronous `getPermDockSync` builds the same instance `getPermDock`
 * would.
 */
export function personaAccess(
  definition: Definition,
  policy: Policy,
  locate: Locator,
): AccessMatrix {
  const personas = Object.keys(definition.personas);
  const diagnostics: Diagnostic[] = [];
  const leaves = listPermissions(policy.vocabulary.permissions);
  const cells = new Map<string, Record<string, AccessCell>>();
  for (const [name, persona] of Object.entries(definition.personas)) {
    try {
      const instance = getPermDockSync(policy, subjectOf(persona));
      for (const leaf of leaves) {
        const row: unknown = definition.rows[leaf.resource] ?? {};
        const entry = cells.get(leaf.key) ?? {};
        entry[name] = instance.can(leaf, row) ? "granted" : "denied";
        cells.set(leaf.key, entry);
      }
    } catch (error) {
      diagnostics.push(
        locate(["personas", name], "permdock", messageOf(error)),
      );
    }
  }
  return {
    personas,
    rows: leaves.map((leaf) => ({
      permission: leaf.key,
      row: rowLabel(definition, leaf.resource),
      cells: cells.get(leaf.key) ?? {},
    })),
    diagnostics,
  };
}
