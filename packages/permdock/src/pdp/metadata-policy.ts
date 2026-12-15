import { canonicalJson } from "../core/canonical-json.ts";
import { compact, isReadonlyArray, isRecord } from "../core/compact.ts";

/**
 * OpenID Federation 1.1 section 6.1: how each superior in a trust chain limits
 * the metadata of the entities below it. Everything that cannot be applied
 * exactly throws a `PolicyError`, which makes the chain invalid.
 */
export class PolicyError extends Error {
  public override name = "PolicyError";
}

type Json = Readonly<Record<string, unknown>>;

type ParameterPolicy = {
  readonly value?: unknown;
  readonly add?: readonly unknown[];
  readonly default?: unknown;
  readonly one_of?: readonly unknown[];
  readonly subset_of?: readonly unknown[];
  readonly superset_of?: readonly unknown[];
  readonly essential?: boolean;
};

/** By entity type, then by metadata parameter. */
export type MetadataPolicy = ReadonlyMap<
  string,
  ReadonlyMap<string, ParameterPolicy>
>;

const OPERATORS: ReadonlySet<string> = new Set([
  "value",
  "add",
  "default",
  "one_of",
  "subset_of",
  "superset_of",
  "essential",
]);

function broken(message: string): never {
  throw new PolicyError(message);
}

function record(value: unknown, what: string): Json {
  return isRecord(value) ? value : broken(`${what} is not an object`);
}

const same = (left: unknown, right: unknown): boolean =>
  canonicalJson(left) === canonicalJson(right);

const has = (list: readonly unknown[], value: unknown): boolean =>
  list.some((item) => same(item, value));

/** Whether every value of `inner` is in `outer`; a non-array has no values. */
function within(inner: unknown, outer: unknown): boolean {
  return (
    Array.isArray(inner) &&
    Array.isArray(outer) &&
    inner.every((item) => has(outer, item))
  );
}

const union = (
  left: readonly unknown[],
  right: readonly unknown[],
): readonly unknown[] => [...left, ...right.filter((item) => !has(left, item))];

const common = (
  left: readonly unknown[],
  right: readonly unknown[],
): readonly unknown[] => left.filter((item) => has(right, item));

function listOperator(
  operators: Json,
  name: string,
): readonly unknown[] | undefined {
  if (!Object.hasOwn(operators, name)) {
    return undefined;
  }
  const value: unknown = operators[name];
  return isReadonlyArray(value) ? value : broken(`${name} is not an array`);
}

/** The combinations section 6.1.3.1 allows; every other one is an error. */
function checked(policy: ParameterPolicy): ParameterPolicy {
  const {
    add,
    one_of: oneOf,
    subset_of: subset,
    superset_of: superset,
  } = policy;
  const allowed =
    (oneOf === undefined ||
      (oneOf.length > 0 &&
        add === undefined &&
        subset === undefined &&
        superset === undefined)) &&
    (add === undefined || subset === undefined || within(add, subset)) &&
    (superset === undefined ||
      subset === undefined ||
      within(superset, subset));
  if (!allowed) {
    return broken("the operators cannot be combined");
  }
  if (!("value" in policy)) {
    return policy;
  }
  const { value } = policy;
  const consistent =
    (add === undefined || within(add, value)) &&
    (oneOf === undefined || has(oneOf, value)) &&
    (subset === undefined || within(value, subset)) &&
    (superset === undefined || within(superset, value)) &&
    (value !== null || (policy.essential !== true && !("default" in policy)));
  return consistent ? policy : broken("value contradicts another operator");
}

function parameterPolicy(input: unknown): ParameterPolicy {
  const operators = record(input, "a parameter policy");
  const essential = operators["essential"];
  if (essential !== undefined && typeof essential !== "boolean") {
    return broken("essential is not a boolean");
  }
  if (operators["default"] === null) {
    return broken("default is null");
  }
  return checked({
    ...(Object.hasOwn(operators, "value") && { value: operators["value"] }),
    ...compact({
      add: listOperator(operators, "add"),
      default: operators["default"],
      one_of: listOperator(operators, "one_of"),
      subset_of: listOperator(operators, "subset_of"),
      superset_of: listOperator(operators, "superset_of"),
      essential,
    }),
  });
}

function equalOr(
  name: "value" | "default",
  upper: ParameterPolicy,
  lower: ParameterPolicy,
): ParameterPolicy {
  if (name in upper && name in lower && !same(upper[name], lower[name])) {
    return broken(`two superiors set another ${name}`);
  }
  if (name in upper) {
    return { [name]: upper[name] };
  }
  return name in lower ? { [name]: lower[name] } : {};
}

function combine(
  upper: readonly unknown[] | undefined,
  lower: readonly unknown[] | undefined,
  how: (
    left: readonly unknown[],
    right: readonly unknown[],
  ) => readonly unknown[],
): readonly unknown[] | undefined {
  return upper === undefined || lower === undefined
    ? (upper ?? lower)
    : how(upper, lower);
}

function mergeParameter(
  upper: ParameterPolicy,
  lower: ParameterPolicy,
): ParameterPolicy {
  return checked({
    ...equalOr("value", upper, lower),
    ...equalOr("default", upper, lower),
    ...compact({
      add: combine(upper.add, lower.add, union),
      one_of: combine(upper.one_of, lower.one_of, common),
      subset_of: combine(upper.subset_of, lower.subset_of, common),
      superset_of: combine(upper.superset_of, lower.superset_of, union),
      essential:
        upper.essential === true || lower.essential === true ? true : undefined,
    }),
  });
}

/** `metadata_policy_crit` of one statement: the operators it requires. */
function criticalOperators(claims: Json): readonly string[] {
  const listed = claims["metadata_policy_crit"];
  if (listed === undefined) {
    return [];
  }
  if (!Array.isArray(listed) || listed.length === 0) {
    return broken("metadata_policy_crit is not a list of operators");
  }
  return listed.map((name) =>
    typeof name === "string"
      ? name
      : broken("metadata_policy_crit is not a list of operators"),
  );
}

/**
 * The combined policy of the Subordinate Statements of a chain (section
 * 6.1.4.1), given from the most superior issuer down to the subject's own.
 */
export function resolveMetadataPolicy(
  statements: readonly Json[],
): MetadataPolicy {
  const critical = statements.flatMap(criticalOperators);
  if (critical.some((name) => !OPERATORS.has(name))) {
    return broken("a critical operator is unknown");
  }
  const resolved = new Map<string, Map<string, ParameterPolicy>>();
  for (const { metadata_policy: policy } of statements) {
    if (policy === undefined) {
      continue;
    }
    for (const [type, parameters] of Object.entries(
      record(policy, "metadata_policy"),
    )) {
      const current = resolved.get(type) ?? new Map<string, ParameterPolicy>();
      resolved.set(type, current);
      for (const [name, operators] of Object.entries(
        record(parameters, "an entity type policy"),
      )) {
        const next = parameterPolicy(operators);
        const upper = current.get(name);
        current.set(
          name,
          upper === undefined ? next : mergeParameter(upper, next),
        );
      }
    }
  }
  return resolved;
}

function applyParameter(input: unknown, policy: ParameterPolicy): unknown {
  let output = "value" in policy ? (policy.value ?? undefined) : input;
  if (policy.add !== undefined) {
    if (output !== undefined && !Array.isArray(output)) {
      return broken("add needs an array");
    }
    output = union(output ?? [], policy.add);
  }
  output ??= policy.default;
  if (output === undefined) {
    return policy.essential === true
      ? broken("an essential parameter is missing")
      : undefined;
  }
  if (policy.one_of !== undefined && !has(policy.one_of, output)) {
    return broken("the value is not one_of the allowed values");
  }
  const { subset_of: subset, superset_of: superset } = policy;
  if (subset !== undefined) {
    if (!Array.isArray(output)) {
      return broken("subset_of needs an array");
    }
    output = output.filter((item) => has(subset, item));
  }
  if (superset !== undefined && !within(superset, output)) {
    return broken("the value lacks a superset_of value");
  }
  return output;
}

/**
 * The subject's metadata for `type` after the policy (section 6.1.4.2). Throws
 * a `PolicyError` when the metadata does not comply.
 */
export function applyMetadataPolicy(
  policy: MetadataPolicy,
  type: string,
  metadata: Json,
): Json {
  const output: Record<string, unknown> = { ...metadata };
  for (const [name, parameter] of policy.get(type) ?? []) {
    const value = applyParameter(
      Object.hasOwn(metadata, name) ? metadata[name] : undefined,
      parameter,
    );
    if (value === undefined) {
      Reflect.deleteProperty(output, name);
    } else {
      Object.defineProperty(output, name, {
        value,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
  }
  return output;
}
