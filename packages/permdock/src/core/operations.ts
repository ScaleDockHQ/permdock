import type { AppData } from "./app-data.ts";
import type { OperationRisk } from "./operation-risks.ts";
import type { Permission, PermissionTree } from "./permission-types.ts";

import { assertAppData } from "./app-data.ts";
import { freezeDeep } from "./freeze.ts";
import { OPERATION_RISKS, isOperationRisk } from "./operation-risks.ts";
import { isForbiddenKey } from "./paths.ts";
import { isPermission, listPermissions } from "./permission-registry.ts";

export type OperationEffect =
  | "read"
  | "write"
  | "delete"
  | "send"
  | "spend"
  | "external";

const OPERATION_EFFECTS: readonly OperationEffect[] = Object.freeze([
  "read",
  "write",
  "delete",
  "send",
  "spend",
  "external",
]);

/**
 * What an approver reads before deciding, one sentence each: why the operation
 * runs, what it changes, which data it touches and how it is undone.
 */
export type OperationExplanation = {
  readonly intent?: string;
  readonly impact?: string;
  readonly data?: string;
  readonly rollback?: string;
};

const EXPLANATION_KEYS = ["intent", "impact", "data", "rollback"] as const;

/**
 * Plain JSON a host reads to label, confirm or gate an operation. PermDock
 * decides on it only through an `ApprovalPolicy` that names `risk`, `effects`
 * or `tags`.
 */
export type OperationMeta = {
  readonly risk?: OperationRisk;
  /** What running the operation does, each effect at most once. */
  readonly effects?: readonly OperationEffect[];
  readonly title?: string;
  readonly description?: string;
  /** Whether the effect can be undone after the operation ran. */
  readonly reversible?: boolean;
  /**
   * Seconds after the call in which it can be undone; never with `reversible:
   * false`.
   */
  readonly undoWindow?: number;
  readonly explanation?: OperationExplanation;
  /**
   * The application's own classes, each at most once. An `ApprovalPolicy` may
   * match on them.
   */
  readonly tags?: readonly string[];
  /** Data the application owns. Plain JSON; PermDock never reads it. */
  readonly x?: AppData;
};

/**
 * Loads the row the check runs on from the operation's input, the binding every
 * surface shares. The row is validated against the permission's resource schema
 * like any request-derived data (invariant 9).
 */
export type OperationData<TInput = never> = {
  // A method type read as a property is bivariant, so an `Operation<{ id: string }>` stays assignable to `Operation`.
  // oxlint-disable-next-line typescript/method-signature-style -- bivariant in TInput
  load(input: TInput): unknown;
}["load"];

/** One entry of the object passed to `defineOperations`. */
export type OperationDefinition = {
  readonly permission: Permission;
  readonly data?: OperationData<unknown>;
  /** The permission each result row is filtered by. */
  readonly results?: Permission;
  readonly meta?: OperationMeta;
};

/**
 * A permission-bound action that agent tools, workflow nodes, MCP operations,
 * HTTP routes and chat commands read by name. `TInput` is the parameter type of
 * `data`; an operation without `data` takes `undefined`.
 */
export type Operation<
  TInput = unknown,
  TName extends string = string,
  TPermission extends Permission = Permission,
> = {
  readonly name: TName;
  readonly permission: TPermission;
  readonly data?: OperationData<TInput>;
  readonly results?: Permission;
  readonly meta: OperationMeta;
};

/** The input type of an operation: the parameter type of its `data` loader. */
export type OperationInput<TOperation> =
  TOperation extends Operation<infer TInput> ? TInput : never;

type InputOf<TDefinition> = TDefinition extends {
  readonly data: (input: infer TInput) => unknown;
}
  ? TInput
  : undefined;

export type OperationMap<
  TDefinitions extends Record<string, OperationDefinition> = Record<
    string,
    OperationDefinition
  >,
> = {
  readonly [TName in keyof TDefinitions & string]: Operation<
    InputOf<TDefinitions[TName]>,
    TName,
    TDefinitions[TName]["permission"]
  >;
};

/**
 * MCP tool-name characters (MCP 2025-11-25, Tools: Tool names), so a name works
 * as a tool name unchanged.
 */
const NAME = /^[A-Za-z0-9_.-]{1,128}$/u;

const META_KEYS: readonly string[] = [
  "risk",
  "effects",
  "title",
  "description",
  "reversible",
  "undoWindow",
  "explanation",
  "tags",
  "x",
];

export function isOperationEffect(value: unknown): value is OperationEffect {
  return OPERATION_EFFECTS.some((effect) => effect === value);
}

function text(name: string, field: string, value: unknown): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(
      `Operation "${name}": meta.${field} must be a non-empty string.`,
    );
  }
  return value;
}

function readExplanation(
  name: string,
  value: unknown,
): OperationExplanation | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(
      `Operation "${name}": meta.explanation must be an object.`,
    );
  }
  for (const key of Object.keys(value)) {
    if (!EXPLANATION_KEYS.some((known) => known === key)) {
      throw new TypeError(
        `Operation "${name}": meta.explanation.${key} is not one of ${EXPLANATION_KEYS.join(", ")}.`,
      );
    }
  }
  const out: { -readonly [K in keyof OperationExplanation]: string } = {};
  for (const key of EXPLANATION_KEYS) {
    const sentence = text(name, `explanation.${key}`, Reflect.get(value, key));
    if (sentence !== undefined) {
      out[key] = sentence;
    }
  }
  return Object.freeze(out);
}

function readTags(name: string, value: unknown): readonly string[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  const tags = Array.isArray(value)
    ? value.filter(
        (tag): tag is string => typeof tag === "string" && tag.trim() !== "",
      )
    : undefined;
  if (
    !Array.isArray(value) ||
    tags?.length !== value.length ||
    new Set(tags).size !== tags.length
  ) {
    throw new TypeError(
      `Operation "${name}": meta.tags must list distinct non-empty strings.`,
    );
  }
  return Object.freeze(tags);
}

function readUndo(
  name: string,
  value: unknown,
  reversible: boolean | undefined,
): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(
      `Operation "${name}": meta.undoWindow must be a whole number of seconds, 1 or more.`,
    );
  }
  if (reversible === false) {
    throw new TypeError(
      `Operation "${name}": meta.undoWindow cannot be set with reversible: false.`,
    );
  }
  return value;
}

function readX(name: string, value: unknown): AppData | undefined {
  if (value === undefined) {
    return undefined;
  }
  try {
    assertAppData(value, "meta.x");
  } catch {
    throw new TypeError(
      `Operation "${name}": meta.x must be a plain JSON object.`,
    );
  }
  // SAFETY: assertAppData accepted the value, a plain JSON object, and the clone keeps that shape.
  return freezeDeep(structuredClone(value) as AppData);
}

/**
 * The frozen `OperationMeta` of operation `name`. Throws a `TypeError` naming
 * the field for a key outside the meta fields or a value a field cannot hold.
 */
export function readOperationMeta(name: string, value: unknown): OperationMeta {
  if (value === undefined) {
    return Object.freeze({});
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`Operation "${name}": meta must be an object.`);
  }
  for (const key of Object.keys(value)) {
    if (!META_KEYS.includes(key)) {
      throw new TypeError(
        `Operation "${name}": meta.${key} is not one of ${META_KEYS.join(", ")}.`,
      );
    }
  }
  const meta: { -readonly [K in keyof OperationMeta]: OperationMeta[K] } = {};
  const risk: unknown = Reflect.get(value, "risk");
  if (risk !== undefined) {
    if (!isOperationRisk(risk)) {
      throw new TypeError(
        `Operation "${name}": meta.risk must be one of ${OPERATION_RISKS.join(", ")}.`,
      );
    }
    meta.risk = risk;
  }
  const effects: unknown = Reflect.get(value, "effects");
  if (effects !== undefined) {
    if (
      !Array.isArray(effects) ||
      !effects.every(isOperationEffect) ||
      new Set(effects).size !== effects.length
    ) {
      throw new TypeError(
        `Operation "${name}": meta.effects must list distinct values of ${OPERATION_EFFECTS.join(", ")}.`,
      );
    }
    meta.effects = Object.freeze([...effects]);
  }
  const title = text(name, "title", Reflect.get(value, "title"));
  if (title !== undefined) {
    meta.title = title;
  }
  const description = text(
    name,
    "description",
    Reflect.get(value, "description"),
  );
  if (description !== undefined) {
    meta.description = description;
  }
  const reversible: unknown = Reflect.get(value, "reversible");
  if (reversible !== undefined) {
    if (typeof reversible !== "boolean") {
      throw new TypeError(
        `Operation "${name}": meta.reversible must be a boolean.`,
      );
    }
    meta.reversible = reversible;
  }
  const undoWindow = readUndo(
    name,
    Reflect.get(value, "undoWindow"),
    meta.reversible,
  );
  if (undoWindow !== undefined) {
    meta.undoWindow = undoWindow;
  }
  const explanation = readExplanation(name, Reflect.get(value, "explanation"));
  if (explanation !== undefined) {
    meta.explanation = explanation;
  }
  const tags = readTags(name, Reflect.get(value, "tags"));
  if (tags !== undefined) {
    meta.tags = tags;
  }
  const x = readX(name, Reflect.get(value, "x"));
  if (x !== undefined) {
    meta.x = x;
  }
  return Object.freeze(meta);
}

function treeLeaf(
  keys: ReadonlyMap<string, Permission>,
  name: string,
  field: "permission" | "results",
  value: unknown,
): Permission {
  if (!isPermission(value)) {
    throw new TypeError(
      `Operation "${name}": ${field} must be a permission from the tree.`,
    );
  }
  if (!keys.has(value.key)) {
    throw new TypeError(
      `Operation "${name}": ${field} ${value.key} is not a permission of the tree passed to defineOperations.`,
    );
  }
  return value;
}

/**
 * Binds each named operation to a permission of `permissions`. Throws at
 * definition time for a permission or `results` outside the tree, a name that
 * is not 1 to 128 of `A-Z a-z 0-9 _ . -` or repeats another case-insensitively,
 * a `data` that is not a function, or meta a field cannot hold.
 */
export function defineOperations<
  const TDefinitions extends Record<string, OperationDefinition>,
>(
  permissions: PermissionTree,
  definitions: TDefinitions,
): OperationMap<TDefinitions> {
  const keys = new Map(
    listPermissions(permissions).map((leaf) => [leaf.key, leaf] as const),
  );
  const seen = new Map<string, string>();
  const out: Record<string, Operation> = {};
  for (const name of Object.keys(definitions)) {
    if (!NAME.test(name) || isForbiddenKey(name)) {
      throw new TypeError(
        `Operation name "${name}" must be 1 to 128 of A-Z a-z 0-9 _ . -.`,
      );
    }
    const folded = name.toLowerCase();
    const previous = seen.get(folded);
    if (previous !== undefined) {
      throw new TypeError(
        `Operation name "${name}" is a duplicate of "${previous}".`,
      );
    }
    seen.set(folded, name);
    const definition: unknown = definitions[name];
    if (
      definition === null ||
      typeof definition !== "object" ||
      Array.isArray(definition)
    ) {
      throw new TypeError(`Operation "${name}" must be an object.`);
    }
    const permission = treeLeaf(
      keys,
      name,
      "permission",
      Reflect.get(definition, "permission"),
    );
    const value: unknown = Reflect.get(definition, "data");
    if (value !== undefined && typeof value !== "function") {
      throw new TypeError(`Operation "${name}": data must be a function.`);
    }
    // SAFETY: a function, checked above; its parameter type is the definition's own.
    const data = value as OperationData<unknown> | undefined;
    const resultsValue: unknown = Reflect.get(definition, "results");
    const results =
      resultsValue === undefined
        ? undefined
        : treeLeaf(keys, name, "results", resultsValue);
    const meta = readOperationMeta(name, Reflect.get(definition, "meta"));
    out[name] = Object.freeze({
      name,
      permission,
      ...(data === undefined ? {} : { data }),
      ...(results === undefined ? {} : { results }),
      meta,
    });
  }
  // SAFETY: every own key of definitions became the frozen operation of that name.
  return Object.freeze(out) as OperationMap<TDefinitions>;
}
