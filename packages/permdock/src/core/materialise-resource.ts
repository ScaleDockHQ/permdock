import type {
  PermissionsOptions,
  Permission,
  PermissionTree,
  RegistryTree,
  ResourceInit,
  ResourceLevel,
  ResourceAudit,
  ResourceLink,
  ResourceNode,
  ResourceQualifier,
  ResourceRelation,
} from "./permission-types.ts";

import {
  NODE_RESOURCE,
  TREE_LEAVES,
  TREE_LOOKUP,
  TREE_REGISTRY,
} from "./brands.ts";
import { freezeDeep } from "./freeze.ts";
import { MAX_GROUP_DEPTH, assertSafeKey } from "./paths.ts";
import {
  actionNames,
  formerKeys,
  formerScopes,
  isResourceInit,
  makeLeaf,
  metaFor,
  resourceMetaFor,
} from "./permission-leaf.ts";
import {
  LEVEL_NAME,
  RESOURCE_NAME,
  assertIncludes,
  normaliseRelation,
  restrictedStopsOf,
} from "./resource-relations.ts";

type BuildContext = {
  readonly former: ReadonlyMap<string, readonly string[]>;
  readonly x: PermissionsOptions<unknown, unknown>["x"];
};

/**
 * The checked `qualifier` option: a field name on a resource with instance
 * actions and no levels, since a stored entry carries one `@` suffix.
 */
function qualifierOf(
  name: string,
  option: unknown,
  instanceActions: number,
  levels: number,
): ResourceQualifier | undefined {
  if (option === undefined) {
    return undefined;
  }
  const field =
    option !== null && typeof option === "object" && "field" in option
      ? option.field
      : undefined;
  if (typeof field !== "string" || field === "") {
    throw new Error(
      `PermDock: qualifier on '${name}' must be { field: string }`,
    );
  }
  assertSafeKey(field, "qualifier field");
  if (instanceActions === 0) {
    throw new Error(
      `PermDock: resource '${name}' declares a qualifier but no instance actions`,
    );
  }
  if (levels > 0) {
    throw new Error(
      `PermDock: resource '${name}' declares both levels and a qualifier; a stored entry carries one of them`,
    );
  }
  return Object.freeze({ field });
}

function materialiseResource(
  init: ResourceInit,
  path: readonly string[],
  registry: Map<string, ResourceNode>,
  leaves: Permission[],
  build: BuildContext,
): PermissionTree {
  const { former } = build;
  const segment = path.at(-1);
  if (segment === undefined) {
    throw new Error(
      "PermDock: resource() cannot be the root of definePermissions",
    );
  }
  const name = init.options.name ?? segment;
  assertSafeKey(name, "resource");
  if (init.options.name !== undefined && !RESOURCE_NAME.test(name)) {
    throw new Error(
      `PermDock: resource name '${name}' must start with a letter and hold only letters, digits, '_' and '-'`,
    );
  }
  if (registry.has(name)) {
    throw new Error(`PermDock: duplicate resource name '${name}'`);
  }
  const prefix = path.join(".");
  const instanceNames = actionNames(init.options.actions);
  const collectionNames = actionNames(init.options.collection);
  if (instanceNames.length === 0 && collectionNames.length === 0) {
    throw new Error(
      `PermDock: resource '${name}' has no actions or collection`,
    );
  }
  const instanceSet = new Set<string>();
  const collectionSet = new Set<string>();
  const node: Record<string, Permission> = {};
  for (const action of instanceNames) {
    assertSafeKey(action, "action");
    if (instanceSet.has(action)) {
      throw new Error(`PermDock: duplicate action '${action}' on '${name}'`);
    }
    instanceSet.add(action);
    const key = `${prefix}.${action}`;
    const leaf = makeLeaf(
      key,
      name,
      action,
      metaFor(init.options.actions, action, build.x?.permission),
      "instance",
      former.get(key),
    );
    node[action] = leaf;
    leaves.push(leaf);
  }
  for (const action of collectionNames) {
    assertSafeKey(action, "action");
    if (instanceSet.has(action) || collectionSet.has(action)) {
      throw new Error(`PermDock: duplicate action '${action}' on '${name}'`);
    }
    collectionSet.add(action);
    const key = `${prefix}.${action}`;
    const leaf = makeLeaf(
      key,
      name,
      action,
      metaFor(init.options.collection, action, build.x?.permission),
      "collection",
      former.get(key),
    );
    node[action] = leaf;
    leaves.push(leaf);
  }
  const parent = init.options.parent;
  if (parent !== undefined) {
    assertSafeKey(parent.field, "parent field");
    assertSafeKey(parent.resource, "parent resource");
  }
  const version = init.options.version;
  if (version !== undefined) {
    assertSafeKey(version, "version field");
  }
  const restrictedOption = init.options.restricted;
  const restricted =
    typeof restrictedOption === "string"
      ? restrictedOption
      : restrictedOption?.field;
  if (restrictedOption !== undefined) {
    if (typeof restricted !== "string") {
      throw new TypeError(
        `PermDock: resource "${name}" restricted must name a field`,
      );
    }
    assertSafeKey(restricted, "restricted field");
  }
  const disclosure = init.options.disclosure ?? "reveal";
  if (disclosure !== "hide" && disclosure !== "reveal") {
    throw new Error(
      `PermDock: resource "${name}" disclosure must be 'hide' or 'reveal'`,
    );
  }
  const self = init.options.self;
  if (self !== undefined && self !== true) {
    throw new Error(`PermDock: resource "${name}" self must be true`);
  }
  const relations: Record<string, ResourceRelation> = {};
  for (const [relationName, spec] of Object.entries(
    init.options.relations ?? {},
  )) {
    assertSafeKey(relationName, "relation");
    relations[relationName] = freezeDeep(
      normaliseRelation(name, relationName, spec),
    );
  }
  const links: Record<string, ResourceLink> = {};
  for (const [linkName, link] of Object.entries(init.options.links ?? {})) {
    assertSafeKey(linkName, "link");
    if (linkName === "parent") {
      throw new Error(
        `PermDock: link 'parent' on '${name}' is reserved; declare it as parent`,
      );
    }
    assertSafeKey(link.field, "link field");
    assertSafeKey(link.resource, "link resource");
    links[linkName] = freezeDeep({
      field: link.field,
      resource: link.resource,
    });
  }
  const restrictedStopList =
    typeof restrictedOption === "object"
      ? restrictedStopsOf(name, restrictedOption, parent, links)
      : undefined;
  const levels: Record<string, ResourceLevel> = {};
  for (const [levelName, condition] of Object.entries(
    init.options.levels ?? {},
  )) {
    if (!LEVEL_NAME.test(levelName)) {
      throw new Error(
        `PermDock: level '${levelName}' on '${name}' must match ^[a-z][a-z0-9_]*$`,
      );
    }
    if (
      condition === null ||
      typeof condition !== "object" ||
      Array.isArray(condition)
    ) {
      throw new Error(
        `PermDock: level '${levelName}' on '${name}' must be a condition object`,
      );
    }
    levels[levelName] = freezeDeep({ ...condition });
  }
  if (Object.keys(levels).length > 0 && instanceSet.size === 0) {
    throw new Error(
      `PermDock: resource '${name}' declares levels but no instance actions`,
    );
  }
  const ordered = init.options.orderedLevels;
  if (ordered !== undefined && ordered !== true) {
    throw new Error(
      `PermDock: orderedLevels on '${name}' must be true when set`,
    );
  }
  if (ordered === true && Object.keys(levels).length < 2) {
    throw new Error(
      `PermDock: resource '${name}' sets orderedLevels with fewer than two levels`,
    );
  }
  const qualifier = qualifierOf(
    name,
    init.options.qualifier,
    instanceSet.size,
    Object.keys(levels).length,
  );
  const meta = resourceMetaFor(name, init.options.meta, build.x?.resource);
  const audit = auditOf(name, init.options.audit, instanceSet);
  const fieldClasses = fieldClassesOfOption(name, init.options.fieldClasses);
  const publicFields = publicFieldsOfOption(name, init.options.publicFields);
  for (const action of [...instanceSet, ...collectionSet]) {
    // SAFETY: node holds the materialised Permission leaves for every declared action.
    const leaf = node[action] as
      | { readonly meta?: { readonly reveals?: readonly string[] } }
      | undefined;
    for (const cls of leaf?.meta?.reveals ?? []) {
      if (fieldClasses === undefined || !Object.hasOwn(fieldClasses, cls)) {
        throw new Error(
          `PermDock: action '${name}.${action}' reveals field class '${cls}', which resource '${name}' does not declare in fieldClasses`,
        );
      }
    }
  }
  const resourceNode: ResourceNode = Object.freeze({
    ...(meta === undefined ? {} : { meta }),
    name,
    path: prefix,
    schema: init.schema,
    id: init.options.id ?? "id",
    parent: parent === undefined ? undefined : freezeDeep({ ...parent }),
    links: freezeDeep(links),
    relations: freezeDeep(relations),
    version,
    restricted,
    ...(restrictedStopList === undefined
      ? {}
      : { restrictedStops: restrictedStopList }),
    disclosure,
    ...(self === true ? { self: true as const } : {}),
    instanceActions: instanceSet,
    collectionActions: collectionSet,
    levels: Object.freeze(levels),
    ...(ordered === true ? { orderedLevels: true as const } : {}),
    ...(audit === undefined ? {} : { audit }),
    ...(qualifier === undefined ? {} : { qualifier }),
    ...(fieldClasses === undefined ? {} : { fieldClasses }),
    ...(publicFields === undefined ? {} : { publicFields }),
  });
  assertIncludes(resourceNode);
  registry.set(name, resourceNode);
  Object.defineProperty(node, NODE_RESOURCE, {
    value: resourceNode,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return freezeDeep(node);
}

/**
 * A resource's `audit` option, checked: `reads: 'logged'`, at least one
 * purpose, each a lower-case SQL-safe name, and an instance action to read.
 */
function auditOf(
  name: string,
  audit: ResourceAudit | undefined,
  instanceActions: ReadonlySet<string>,
): ResourceAudit | undefined {
  if (audit === undefined) {
    return undefined;
  }
  if (audit === null || typeof audit !== "object") {
    throw new TypeError(
      `PermDock: audit on resource '${name}' must be { reads: 'logged', purposes }`,
    );
  }
  if (audit.reads !== "logged") {
    throw new Error(
      `PermDock: audit.reads on resource '${name}' must be 'logged'`,
    );
  }
  const purposes: unknown = audit.purposes;
  if (
    !Array.isArray(purposes) ||
    purposes.length === 0 ||
    !purposes.every(
      (purpose) => typeof purpose === "string" && PURPOSE.test(purpose),
    )
  ) {
    throw new Error(
      `PermDock: audit.purposes on resource '${name}' must list at least one purpose matching ^[a-z][a-z0-9_]*$`,
    );
  }
  if (instanceActions.size === 0) {
    throw new Error(
      `PermDock: resource '${name}' logs reads but declares no instance actions`,
    );
  }
  return freezeDeep({
    reads: "logged",
    // SAFETY: every item was checked to be a string above.
    purposes: [...new Set(purposes as readonly string[])],
  });
}

const PURPOSE = /^[a-z][a-z0-9_]*$/u;

/**
 * The resource a `definePermissions` resource node was built from, read from
 * the node itself.
 */
export function resourceOfNode(
  node: PermissionTree | Permission,
): ResourceNode | undefined {
  if (!Object.hasOwn(node, NODE_RESOURCE)) {
    return undefined;
  }
  const value: unknown = Reflect.get(node, NODE_RESOURCE);
  return isResourceNode(value) ? value : undefined;
}

function isResourceNode(value: unknown): value is ResourceNode {
  return (
    value !== null &&
    typeof value === "object" &&
    "name" in value &&
    "instanceActions" in value
  );
}

export function walk(
  input: unknown,
  path: readonly string[],
  registry: Map<string, ResourceNode>,
  leaves: Permission[],
  depth: number,
  build: BuildContext,
): PermissionTree {
  if (depth > MAX_GROUP_DEPTH) {
    throw new Error(
      `PermDock: permission group nesting exceeds ${MAX_GROUP_DEPTH}`,
    );
  }
  if (isResourceInit(input)) {
    return materialiseResource(input, path, registry, leaves, build);
  }
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new Error(
      `PermDock: definePermissions expected a group or resource at '${path.join(".")}'`,
    );
  }
  const group: Record<string, PermissionTree | Permission> = {};
  for (const key of Object.keys(input)) {
    assertSafeKey(key, "group");
    // SAFETY: input is a non-null, non-array object checked above; key is one of its own keys.
    group[key] = walk(
      (input as Record<string, unknown>)[key],
      [...path, key],
      registry,
      leaves,
      depth + 1,
      build,
    );
  }
  return group;
}

/**
 * The leaf a name resolves to: current key or scope first, then former ones,
 * each in leaf order.
 */
function lookupOf(
  leaves: readonly Permission[],
): ReadonlyMap<string, Permission> {
  const found = new Map<string, Permission>();
  for (const leaf of leaves) {
    for (const name of [leaf.key, leaf.scope]) {
      if (!found.has(name)) {
        found.set(name, leaf);
      }
    }
  }
  for (const leaf of leaves) {
    for (const name of [...formerKeys(leaf), ...formerScopes(leaf)]) {
      if (!found.has(name)) {
        found.set(name, leaf);
      }
    }
  }
  return found;
}

function fieldClassesOfOption(
  name: string,
  raw: Readonly<Record<string, readonly string[]>> | undefined,
): Readonly<Record<string, readonly string[]>> | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const out: Record<string, readonly string[]> = {};
  for (const [className, fields] of Object.entries(raw)) {
    assertSafeKey(className, `field class on '${name}'`);
    if (
      !Array.isArray(fields) ||
      fields.length === 0 ||
      fields.some((field) => typeof field !== "string" || field === "")
    ) {
      throw new TypeError(
        `PermDock: fieldClasses.${className} on '${name}' must be a non-empty array of field names`,
      );
    }
    const list: string[] = [];
    // SAFETY: validated above to be an array of non-empty strings.
    for (const field of fields as readonly string[]) {
      assertSafeKey(field, `field class '${className}' field on '${name}'`);
      if (!list.includes(field)) {
        list.push(field);
      }
    }
    out[className] = Object.freeze(list);
  }
  return Object.keys(out).length === 0 ? undefined : Object.freeze(out);
}

function publicFieldsOfOption(
  name: string,
  raw: readonly string[] | undefined,
): readonly string[] | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (
    !Array.isArray(raw) ||
    raw.some((field) => typeof field !== "string" || field === "")
  ) {
    throw new TypeError(
      `PermDock: publicFields on '${name}' must be an array of field names`,
    );
  }
  const list: string[] = [];
  // SAFETY: validated above to be an array of non-empty strings.
  for (const field of raw as readonly string[]) {
    assertSafeKey(field, `publicFields entry on '${name}'`);
    if (!list.includes(field)) {
      list.push(field);
    }
  }
  return Object.freeze(list);
}

export function attachRegistry(
  tree: PermissionTree,
  registry: ReadonlyMap<string, ResourceNode>,
  leaves: readonly Permission[],
): RegistryTree {
  // SAFETY: both RegistryTree symbol properties are defined on the tree right below.
  const attached = tree as RegistryTree;
  Object.defineProperty(attached, TREE_REGISTRY, {
    value: registry,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  Object.defineProperty(attached, TREE_LOOKUP, {
    value: lookupOf(leaves),
    enumerable: false,
    writable: false,
    configurable: false,
  });
  Object.defineProperty(attached, TREE_LEAVES, {
    value: Object.freeze([...leaves]),
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return attached;
}
