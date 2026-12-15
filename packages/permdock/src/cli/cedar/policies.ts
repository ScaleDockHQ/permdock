import { isRecord } from "../../core/compact.ts";
import { configError } from "../core/errors.ts";
import { CEDAR_ROLE } from "./schema.ts";

/**
 * What a policy's scope and conditions say about the principal: the roles it is
 * limited to (`undefined` for every role), and an entity PermDock knows nothing
 * about, such as one user or a group that is not a role.
 */
export type CedarReach = {
  readonly roles: ReadonlySet<string> | undefined;
  readonly entity: string | undefined;
};

export type CedarRule = {
  readonly id: string;
  readonly effect: "permit" | "forbid";
  readonly reach: CedarReach;
  /** The scope says `is T` about the principal. */
  readonly principalType: string | undefined;
  /** Action ids, or `undefined` for every action. */
  readonly actions: readonly string[] | undefined;
  /** The resource type, or `undefined` for every type. */
  readonly resourceType: string | undefined;
  /** The scope names one resource, or a container. */
  readonly oneResource: boolean;
  /** Conditions that are more than a role test. */
  readonly conditional: boolean;
};

type Json = Readonly<Record<string, unknown>>;
type Entity = { readonly type: string; readonly id: string };
type Slots = Readonly<Record<string, unknown>>;

function malformed(id: string, what: string): Error {
  return configError(
    `PermDock CLI: Cedar policy '${id}' has ${what} this version of PermDock does not read; it checks the JSON policy format of Cedar 4`,
  );
}

function entityOf(value: unknown): Entity | undefined {
  const raw =
    isRecord(value) && isRecord(value["__entity"]) ? value["__entity"] : value;
  return isRecord(raw) &&
    typeof raw["type"] === "string" &&
    typeof raw["id"] === "string"
    ? { type: raw["type"], id: raw["id"] }
    : undefined;
}

/** The entity of a scope constraint, with a template slot filled from its link. */
function constraintEntity(id: string, constraint: Json, slots: Slots): Entity {
  const slot = constraint["slot"];
  const found = entityOf(
    typeof slot === "string" ? slots[slot] : constraint["entity"],
  );
  if (found === undefined) {
    throw malformed(id, "a scope entity");
  }
  return found;
}

function unqualified(type: string, namespace: string): string {
  return namespace !== "" && type.startsWith(`${namespace}::`)
    ? type.slice(namespace.length + 2)
    : type;
}

function reachOf(entity: Entity, type: string): CedarReach {
  return type === CEDAR_ROLE
    ? { roles: new Set([entity.id]), entity: undefined }
    : { roles: undefined, entity: `${entity.type}::"${entity.id}"` };
}

const EVERYONE: CedarReach = { roles: undefined, entity: undefined };

function principalOf(
  id: string,
  constraint: unknown,
  slots: Slots,
  namespace: string,
): { readonly reach: CedarReach; readonly type: string | undefined } {
  if (!isRecord(constraint)) {
    throw malformed(id, "a principal");
  }
  const within = (holder: Json): CedarReach => {
    const entity = constraintEntity(id, holder, slots);
    return reachOf(entity, unqualified(entity.type, namespace));
  };
  switch (constraint["op"]) {
    case "All":
      return { reach: EVERYONE, type: undefined };
    case "in":
      return { reach: within(constraint), type: undefined };
    case "==": {
      const entity = constraintEntity(id, constraint, slots);
      return {
        reach: { roles: undefined, entity: `${entity.type}::"${entity.id}"` },
        type: undefined,
      };
    }
    case "is": {
      const type = constraint["entity_type"];
      if (typeof type !== "string") {
        throw malformed(id, "a principal type");
      }
      const inside = constraint["in"];
      return {
        reach: isRecord(inside) ? within(inside) : EVERYONE,
        type: unqualified(type, namespace),
      };
    }
    default:
      throw malformed(id, "a principal operator");
  }
}

function actionsOf(
  id: string,
  constraint: unknown,
  namespace: string,
): readonly string[] | undefined {
  if (!isRecord(constraint)) {
    throw malformed(id, "an action");
  }
  if (constraint["op"] === "All") {
    return undefined;
  }
  const listed = constraint["entities"];
  const entities = Array.isArray(listed)
    ? listed.map(entityOf)
    : [entityOf(constraint["entity"])];
  if (constraint["op"] !== "==" && constraint["op"] !== "in") {
    throw malformed(id, "an action operator");
  }
  return entities.map((entity) => {
    if (entity === undefined) {
      throw malformed(id, "an action entity");
    }
    // An action of another namespace is another action, so its name stays whole.
    return unqualified(entity.type, namespace) === "Action"
      ? entity.id
      : `${entity.type}::"${entity.id}"`;
  });
}

function resourceOf(
  id: string,
  constraint: unknown,
  slots: Slots,
  namespace: string,
): { readonly type: string | undefined; readonly one: boolean } {
  if (!isRecord(constraint)) {
    throw malformed(id, "a resource");
  }
  switch (constraint["op"]) {
    case "All":
      return { type: undefined, one: false };
    case "==":
      return {
        type: unqualified(
          constraintEntity(id, constraint, slots).type,
          namespace,
        ),
        one: true,
      };
    case "in":
      constraintEntity(id, constraint, slots);
      return { type: undefined, one: true };
    case "is": {
      const type = constraint["entity_type"];
      if (typeof type !== "string") {
        throw malformed(id, "a resource type");
      }
      return {
        type: unqualified(type, namespace),
        one: constraint["in"] !== undefined && constraint["in"] !== null,
      };
    }
    default:
      throw malformed(id, "a resource operator");
  }
}

/** The entities of `Value` or of a `Set` of them. */
function literals(expression: unknown): readonly Entity[] | undefined {
  if (!isRecord(expression)) {
    return undefined;
  }
  const set = expression["Set"];
  const items = Array.isArray(set) ? set : [expression];
  const found = items.map((item) =>
    isRecord(item) ? entityOf(item["Value"]) : undefined,
  );
  return found.every((entity) => entity !== undefined) ? found : undefined;
}

/** The roles of `principal in Role::"x"` or `principal in [Role::"x", …]`. */
function roleTest(
  expression: unknown,
  namespace: string,
): ReadonlySet<string> | undefined {
  const test = isRecord(expression) ? expression["in"] : undefined;
  const left = isRecord(test) ? test["left"] : undefined;
  if (!isRecord(test) || !isRecord(left) || left["Var"] !== "principal") {
    return undefined;
  }
  const entities = literals(test["right"]);
  return entities?.every(
    (entity) => unqualified(entity.type, namespace) === CEDAR_ROLE,
  ) === true
    ? new Set(entities.map((entity) => entity.id))
    : undefined;
}

function conjuncts(expression: unknown): readonly unknown[] {
  const and = isRecord(expression) ? expression["&&"] : undefined;
  return isRecord(and)
    ? [...conjuncts(and["left"]), ...conjuncts(and["right"])]
    : [expression];
}

/**
 * Role tests every `when` of the policy must pass, and whether anything else is
 * tested. Only a test joined with `&&` narrows the policy for certain.
 */
function conditionsOf(
  id: string,
  conditions: unknown,
  namespace: string,
): {
  readonly tests: readonly ReadonlySet<string>[];
  readonly conditional: boolean;
} {
  if (conditions === undefined) {
    return { tests: [], conditional: false };
  }
  if (!Array.isArray(conditions)) {
    throw malformed(id, "conditions");
  }
  const tests: ReadonlySet<string>[] = [];
  let conditional = false;
  for (const condition of conditions) {
    const kind = isRecord(condition) ? condition["kind"] : undefined;
    if (!isRecord(condition) || (kind !== "when" && kind !== "unless")) {
      throw malformed(id, "a condition");
    }
    for (const part of kind === "when" ? conjuncts(condition["body"]) : [{}]) {
      const roles = roleTest(part, namespace);
      if (roles === undefined) {
        conditional = true;
      } else {
        tests.push(roles);
      }
    }
  }
  return { tests, conditional };
}

function rule(
  id: string,
  policy: unknown,
  slots: Slots,
  namespace: string,
): CedarRule {
  const effect = isRecord(policy) ? policy["effect"] : undefined;
  if (!isRecord(policy) || (effect !== "permit" && effect !== "forbid")) {
    throw malformed(id, "an effect");
  }
  const principal = principalOf(id, policy["principal"], slots, namespace);
  const resource = resourceOf(id, policy["resource"], slots, namespace);
  const { tests, conditional } = conditionsOf(
    id,
    policy["conditions"],
    namespace,
  );
  let { roles } = principal.reach;
  for (const test of tests) {
    const before = roles;
    roles =
      before === undefined
        ? test
        : new Set([...test].filter((name) => before.has(name)));
  }
  return {
    id,
    effect,
    reach: { roles, entity: principal.reach.entity },
    principalType: principal.type,
    actions: actionsOf(id, policy["action"], namespace),
    resourceType: resource.type,
    oneResource: resource.one,
    conditional,
  };
}

/**
 * The rules of a policy set in Cedar's JSON format, with every template link
 * filled in; a template nobody linked permits nothing. A policy this reader
 * does not understand throws, so no policy is skipped in silence.
 */
export function cedarRules(
  document: unknown,
  namespace: string,
): readonly CedarRule[] {
  const statics = isRecord(document) ? document["staticPolicies"] : undefined;
  if (!isRecord(document) || !isRecord(statics)) {
    throw configError(
      "PermDock CLI: not a Cedar policy set in the JSON format; write one with cedar translate-policy --direction cedar-to-json",
    );
  }
  const templates = document["templates"] ?? {};
  const links = document["templateLinks"] ?? [];
  if (!isRecord(templates) || !Array.isArray(links)) {
    throw configError(
      "PermDock CLI: the templates or templateLinks of the Cedar policy set are malformed",
    );
  }
  return [
    ...Object.entries(statics).map(([id, policy]) =>
      rule(id, policy, {}, namespace),
    ),
    ...links.map((link: unknown) => {
      const template = isRecord(link) ? link["templateId"] : undefined;
      const id = isRecord(link) ? link["newId"] : undefined;
      const values = isRecord(link) ? link["values"] : undefined;
      if (
        typeof template !== "string" ||
        typeof id !== "string" ||
        !isRecord(values) ||
        !Object.hasOwn(templates, template)
      ) {
        throw configError(
          "PermDock CLI: a template link of the Cedar policy set is malformed",
        );
      }
      return rule(id, templates[template], values, namespace);
    }),
  ];
}
