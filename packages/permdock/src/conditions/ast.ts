import { canonicalDuration } from "./clock.ts";

export type ConditionRef = { readonly ref: string };

export type ConditionDate = { readonly date: string };

/**
 * The decision clock as an operand: `now`, or `now` plus (`after`) or minus
 * (`before`) an ISO 8601 `duration`. Compared with a `date-time` or `date`
 * column; the answer changes with the clock, not with the data.
 */
export type ConditionClock =
  | { readonly clock: "now"; readonly duration?: undefined }
  | { readonly clock: "after" | "before"; readonly duration: string };

export type ConditionValue =
  | string
  | number
  | boolean
  | null
  | readonly ConditionValue[]
  | ConditionRef
  | ConditionDate
  | ConditionClock;

export type ComparisonOp =
  | "eq"
  | "ne"
  | "gt"
  | "gte"
  | "lt"
  | "lte"
  | "contains";

export type ComparisonCondition = {
  readonly op: ComparisonOp;
  readonly field: string;
  readonly value: ConditionValue;
};

export type InCondition = {
  readonly op: "in" | "notIn";
  readonly field: string;
  readonly value: readonly ConditionValue[] | ConditionRef;
};

export type IsNullCondition = {
  readonly op: "isNull";
  readonly field: string;
  readonly value: boolean;
};

export type AndCondition = {
  readonly op: "and";
  readonly conditions: readonly Condition[];
};

export type OrCondition = {
  readonly op: "or";
  readonly conditions: readonly Condition[];
};

export type NotCondition = {
  readonly op: "not";
  readonly condition: Condition;
};

export type MemberOfCondition = {
  readonly op: "memberOf";
  /** A declared scope name (or the `tenant` / `team` alias), or `'resource'`. */
  readonly scope: string;
  readonly field: string;
  readonly roles: readonly string[];
  readonly resource?: string;
  readonly parents?: readonly MemberOfParent[];
};

/**
 * A row field holding an ancestor's id. The keyed form matches only a
 * membership on that resource; a bare field name matches a membership on any
 * resource whose id equals the field.
 */
export type MemberOfParent =
  | string
  | { readonly field: string; readonly resource: string };

export function parentHop(parent: MemberOfParent): {
  readonly field: string;
  readonly resource?: string;
} {
  return typeof parent === "string" ? { field: parent } : parent;
}

/**
 * The subject holds `relation` on the `resource` instance whose id the row's
 * `field` holds, or on one of its ancestors within `depth` parent hops.
 * Evaluated through a `RelationSource` in process, the closure table in RLS,
 * and, given relation mappings, a subquery in the `toWhere` compilers.
 */
export type RelatedCondition = {
  readonly op: "related";
  readonly resource: string;
  readonly relation: string;
  /**
   * The row's own id field, or (with `parent` or `hops`) the field holding the
   * next instance's id.
   */
  readonly field: string;
  /**
   * Parent hops walked above the first `resource` instance; `0` reads only that
   * instance.
   */
  readonly depth: number;
  /** The row is a child of `resource`, reached through `field`. */
  readonly parent?: true;
  /**
   * To-one links from the row to `resource`: `field` points at the first hop's
   * resource, each later hop follows `link` on the resource before it, and the
   * last hop's resource is `resource`.
   */
  readonly hops?: readonly RelatedHop[];
  /**
   * The `resource` instances the subject holds a resource role on; replaces the
   * `relation` lookup (`relation` is then empty).
   */
  readonly ids?: readonly string[];
  readonly permission?: string;
  /**
   * The row's boolean column that keeps ancestor grants out: with `parent` or
   * `hops`, a restricted row matches nothing; without, the walk stops at the
   * row.
   */
  readonly restricted?: string;
  readonly restrictedAncestors?: RestrictedAncestors;
  readonly passRestricted?: true;
  /**
   * The row's timestamp field: the relation counts when the holder's window (an
   * edge's `startsAt` / `expiresAt`, a principal relation's `period`) covered
   * that instant, instead of the decision's clock.
   */
  readonly at?: string;
};

export type RestrictedAncestors = {
  readonly resource: string;
  readonly id: string;
  readonly parent: string;
  readonly depth: number;
  readonly field: string;
};

export type RelatedHop = { readonly link: string; readonly resource: string };

export type OpaqueCondition = {
  readonly op: "opaque";
  readonly sql: string;
  readonly fingerprint: string;
};

export type SqlFunctionField = { readonly field: string };

export type SqlFunctionArg = ConditionValue | SqlFunctionField;

export type SqlFunctionCondition = {
  readonly op: "sqlFunction";
  readonly name: string;
  readonly args: readonly SqlFunctionArg[];
  /**
   * The set form: the row's `column` must be one of the ids the function
   * returns, called once per statement as `"column" in (select name(args))`.
   * Row-field args are not passed to the function.
   */
  readonly set?: { readonly column: string };
  readonly twin: Condition;
};

/**
 * The request's session was checked against the Auth server while the subject
 * was resolved (`liveSession: true`), not only verified from the token: a
 * revoked session still verifies until `exp`. Written `{ subject: { session: {
 * live: true } } }`.
 */
export type LiveSessionCondition = { readonly op: "liveSession" };

export type Condition =
  | ComparisonCondition
  | InCondition
  | IsNullCondition
  | AndCondition
  | OrCondition
  | NotCondition
  | MemberOfCondition
  | RelatedCondition
  | OpaqueCondition
  | SqlFunctionCondition
  | LiveSessionCondition;

export function isConditionRef(value: unknown): value is ConditionRef {
  return (
    value !== null &&
    typeof value === "object" &&
    "ref" in value &&
    typeof value.ref === "string"
  );
}

export function isConditionDate(value: unknown): value is ConditionDate {
  return (
    value !== null &&
    typeof value === "object" &&
    "date" in value &&
    typeof value.date === "string" &&
    !("ref" in value) &&
    !("clock" in value)
  );
}

export function isConditionClock(value: unknown): value is ConditionClock {
  if (value === null || typeof value !== "object" || !("clock" in value)) {
    return false;
  }
  const keys = Object.keys(value);
  if (value.clock === "now") {
    return keys.length === 1;
  }
  return (
    (value.clock === "after" || value.clock === "before") &&
    keys.length === 2 &&
    "duration" in value &&
    typeof value.duration === "string" &&
    canonicalDuration(value.duration) !== undefined
  );
}

export function isCondition(value: unknown): value is Condition {
  return (
    value !== null &&
    typeof value === "object" &&
    "op" in value &&
    typeof value.op === "string"
  );
}

export function isSqlFunctionField(value: unknown): value is SqlFunctionField {
  return (
    value !== null &&
    typeof value === "object" &&
    "field" in value &&
    typeof value.field === "string" &&
    !("ref" in value) &&
    !("date" in value) &&
    !("op" in value)
  );
}

export function hasConditionOp(
  condition: Condition | undefined,
  op: Condition["op"],
): boolean {
  if (condition === undefined) {
    return false;
  }
  if (condition.op === op) {
    return true;
  }
  switch (condition.op) {
    case "and":
    case "or":
      return condition.conditions.some((child) => hasConditionOp(child, op));
    case "not":
      return hasConditionOp(condition.condition, op);
    case "sqlFunction":
      return hasConditionOp(condition.twin, op);
    case "eq":
    case "ne":
    case "gt":
    case "gte":
    case "lt":
    case "lte":
    case "contains":
    case "in":
    case "notIn":
    case "isNull":
    case "memberOf":
    case "related":
    case "opaque":
    case "liveSession":
      return false;
    default: {
      const exhaustive: never = condition;
      /* v8 ignore next */
      return exhaustive;
    }
  }
}

/**
 * The fields `condition` compares with a clock reference, in order and repeated
 * per comparison.
 */
export function clockFieldsOf(condition: Condition | undefined): string[] {
  if (condition === undefined) {
    return [];
  }
  switch (condition.op) {
    case "and":
    case "or":
      return condition.conditions.flatMap((child) => clockFieldsOf(child));
    case "not":
      return clockFieldsOf(condition.condition);
    case "sqlFunction":
      return clockFieldsOf(condition.twin);
    case "eq":
    case "ne":
    case "gt":
    case "gte":
    case "lt":
    case "lte":
      return isConditionClock(condition.value) ? [condition.field] : [];
    case "contains":
    case "in":
    case "notIn":
    case "isNull":
    case "memberOf":
    case "related":
    case "opaque":
    case "liveSession":
      return [];
    default: {
      const exhaustive: never = condition;
      /* v8 ignore next */
      return exhaustive;
    }
  }
}

/**
 * Whether a comparison in `condition` reads the clock (`clock.now()`,
 * `clock.after(d)`, `clock.before(d)`): the answer then changes with time, not
 * with the data or a new snapshot.
 */
export function hasClockCondition(condition: Condition | undefined): boolean {
  return clockFieldsOf(condition).length > 0;
}
