import type { Permission, PermissionTree } from "../../index.ts";

import { compact, isRecord } from "../../core/compact.ts";
import { resourceJsonSchema } from "../../core/resource-schema.ts";
import { getResource, listPermissions } from "../../index.ts";
import { configError } from "../core/errors.ts";

/** A type of the Cedar JSON schema format, as far as a catalog can express it. */
export type CedarType =
  | { readonly type: "String" | "Long" | "Boolean" }
  | { readonly type: "Set"; readonly element: CedarType }
  | CedarRecord;

export type CedarRecord = {
  readonly type: "Record";
  readonly attributes: Readonly<
    Record<string, CedarType & { readonly required: boolean }>
  >;
};

export type CedarEntityType = {
  readonly memberOfTypes?: readonly string[];
  readonly shape?: CedarRecord;
};

export type CedarAction = {
  readonly appliesTo: {
    readonly principalTypes: readonly string[];
    readonly resourceTypes: readonly string[];
    readonly context: CedarRecord;
  };
};

/** A Cedar schema in the JSON format: one definition per namespace. */
export type CedarSchema = Readonly<
  Record<
    string,
    {
      readonly entityTypes: Readonly<Record<string, CedarEntityType>>;
      readonly actions: Readonly<Record<string, CedarAction>>;
    }
  >
>;

export const CEDAR_PRINCIPAL = "User";
export const CEDAR_ROLE = "Role";

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const RESERVED = new Set([
  "Bool",
  "Boolean",
  "Entity",
  "Extension",
  "Long",
  "Record",
  "Set",
  "String",
]);

/** `billing.line-item` is the entity type `BillingLineItem`. */
export function cedarTypeOf(resource: string): string {
  const name = resource
    .split(/[^A-Za-z0-9]+/u)
    .filter((part) => part !== "")
    .map((part) => `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join("");
  if (!IDENTIFIER.test(name) || RESERVED.has(name)) {
    throw configError(
      `PermDock CLI: resource '${resource}' has no Cedar entity type: '${name}' is not a free Cedar identifier`,
    );
  }
  return name;
}

/** Throws on a namespace Cedar cannot parse, or the reserved `__cedar`. */
export function checkNamespace(namespace: string): string {
  const parts = namespace.split("::");
  if (
    namespace !== "" &&
    parts.some((part) => !IDENTIFIER.test(part) || part === "__cedar")
  ) {
    throw configError(
      `PermDock CLI: '${namespace}' is not a Cedar namespace; write Name or Outer::Inner`,
    );
  }
  return namespace;
}

/**
 * The entity type of every resource, by resource name. Two resources with one
 * type, or a resource that takes the name of the principal or role type, would
 * make a policy mean something else, so both throw.
 */
export function cedarTypes(
  permissions: readonly Permission[],
): ReadonlyMap<string, string> {
  const owners = new Map<string, string>([
    [CEDAR_PRINCIPAL, "the principal"],
    [CEDAR_ROLE, "the roles"],
  ]);
  const types = new Map<string, string>();
  for (const { resource } of permissions) {
    if (types.has(resource)) {
      continue;
    }
    const type = cedarTypeOf(resource);
    const owner = owners.get(type);
    if (owner !== undefined) {
      throw configError(
        `PermDock CLI: resource '${resource}' and ${owner} both map to the Cedar entity type '${type}'`,
      );
    }
    owners.set(type, `resource '${resource}'`);
    types.set(resource, type);
  }
  return types;
}

const MAX_DEPTH = 8;

function dereference(root: unknown, schema: unknown): unknown {
  let current = schema;
  for (let hops = 0; hops < MAX_DEPTH; hops += 1) {
    const ref = isRecord(current) ? current["$ref"] : undefined;
    const name =
      typeof ref === "string"
        ? /^#\/\$defs\/([^/]+)$/u.exec(ref)?.[1]
        : undefined;
    if (name === undefined) {
      return ref === undefined ? current : undefined;
    }
    const defs = isRecord(root) ? root["$defs"] : undefined;
    current =
      isRecord(defs) && Object.hasOwn(defs, name) ? defs[name] : undefined;
  }
  return undefined;
}

type Typed = { readonly type: CedarType; readonly nullable: boolean };

/**
 * The Cedar type of one JSON Schema node. `undefined` when Cedar has none (a
 * fractional number, a union, an open object), so the attribute is left out
 * instead of declared with a wrong type.
 */
function typed(
  root: unknown,
  schema: unknown,
  depth: number,
): Typed | undefined {
  const node = dereference(root, schema);
  if (!isRecord(node) || depth > MAX_DEPTH) {
    return undefined;
  }
  const variants = Array.isArray(node["anyOf"]) ? node["anyOf"] : node["oneOf"];
  if (Array.isArray(variants)) {
    const present = variants.filter(
      (item) => !(isRecord(item) && item["type"] === "null"),
    );
    const only =
      present.length === 1 ? typed(root, present[0], depth + 1) : undefined;
    return only === undefined
      ? undefined
      : { type: only.type, nullable: only.nullable || variants.length > 1 };
  }
  const declared = Array.isArray(node["type"]) ? node["type"] : [node["type"]];
  const names = declared.filter((name) => name !== "null");
  const type =
    names.length === 1 ? cedarType(root, node, names[0], depth) : undefined;
  return type === undefined
    ? undefined
    : { type, nullable: names.length < declared.length };
}

function cedarType(
  root: unknown,
  node: Readonly<Record<string, unknown>>,
  name: unknown,
  depth: number,
): CedarType | undefined {
  switch (name) {
    case "string":
      return { type: "String" };
    case "integer":
      return { type: "Long" };
    case "boolean":
      return { type: "Boolean" };
    case "array": {
      const element = typed(root, node["items"], depth + 1);
      return element === undefined || element.nullable
        ? undefined
        : { type: "Set", element: element.type };
    }
    case "object":
      return record(root, node, depth + 1).shape;
    default:
      return undefined;
  }
}

function record(
  root: unknown,
  node: unknown,
  depth: number,
): { readonly shape?: CedarRecord; readonly left: readonly string[] } {
  const properties = isRecord(node) ? node["properties"] : undefined;
  if (!isRecord(node) || !isRecord(properties)) {
    return { left: [] };
  }
  const required = new Set(
    Array.isArray(node["required"]) ? node["required"] : [],
  );
  const attributes: [string, CedarType & { readonly required: boolean }][] = [];
  const left: string[] = [];
  for (const [name, property] of Object.entries(properties)) {
    const found = typed(root, property, depth);
    if (found === undefined) {
      left.push(name);
    } else {
      attributes.push([
        name,
        { ...found.type, required: required.has(name) && !found.nullable },
      ]);
    }
  }
  return {
    shape: { type: "Record", attributes: Object.fromEntries(attributes) },
    left,
  };
}

export type CedarSchemaResult = {
  readonly schema: CedarSchema;
  /** `resource.field` for each top-level field Cedar has no type for. */
  readonly leftOut: readonly string[];
};

/**
 * The catalog as a Cedar schema: one action per permission key, one entity type
 * per resource with the attributes of its row schema, `User` in `Role` as the
 * principal, and a resource's `parent` as `memberOfTypes`.
 */
export function cedarSchema(
  tree: PermissionTree,
  namespace: string,
): CedarSchemaResult {
  const permissions = listPermissions(tree).toSorted((a, b) =>
    a.key < b.key ? -1 : 1,
  );
  const types = cedarTypes(permissions);
  const entityTypes: Record<string, CedarEntityType> = {
    [CEDAR_PRINCIPAL]: { memberOfTypes: [CEDAR_ROLE] },
    [CEDAR_ROLE]: {},
  };
  const leftOut: string[] = [];
  for (const [resource, type] of types) {
    const node = getResource(tree, resource);
    const schema = node === undefined ? undefined : resourceJsonSchema(node);
    const { shape, left } = record(schema, dereference(schema, schema), 0);
    leftOut.push(...left.map((field) => `${resource}.${field}`));
    const parent = types.get(node?.parent?.resource ?? "");
    entityTypes[type] = compact({
      memberOfTypes: parent === undefined ? undefined : [parent],
      shape,
    });
  }
  const actions = Object.fromEntries(
    permissions.map((permission): [string, CedarAction] => [
      permission.key,
      {
        appliesTo: {
          principalTypes: [CEDAR_PRINCIPAL],
          resourceTypes: [types.get(permission.resource) ?? ""],
          context: { type: "Record", attributes: {} },
        },
      },
    ]),
  );
  return { schema: { [namespace]: { entityTypes, actions } }, leftOut };
}
