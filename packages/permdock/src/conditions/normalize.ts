import type {
  Condition,
  ConditionClock,
  ConditionValue,
  SqlFunctionArg,
} from "./ast.ts";

import { sole } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { assertSafeKey, ownKeys } from "../core/paths.ts";
import { isCondition, isConditionDate, isConditionRef } from "./ast.ts";
import { canonicalDuration } from "./clock.ts";
import { opaque } from "./opaque.ts";
import { isSubjectRef } from "./refs.ts";
import {
  assertPortableTwin,
  assertSqlFunctionArg,
  assertSqlFunctionName,
  assertSqlFunctionSet,
} from "./sql-function-assert.ts";

const FIELD_OPS: ReadonlySet<string> = new Set([
  "eq",
  "ne",
  "gt",
  "gte",
  "lt",
  "lte",
  "contains",
  "in",
  "notIn",
  "isNull",
]);

// A clock meets a `date-time` or `date` column: a string or a `Date`. Any other
// column type (a number, a boolean) takes every operand but a clock.
type Operand<V> = unknown extends V
  ? unknown
  : NonNullable<V> extends string | Date
    ? unknown
    :
        | string
        | number
        | boolean
        | bigint
        | Date
        | null
        | readonly unknown[]
        | { readonly ref: string };

export type FieldOperator<V = unknown> = {
  readonly eq?: Operand<V>;
  readonly ne?: Operand<V>;
  readonly gt?: Operand<V>;
  readonly gte?: Operand<V>;
  readonly lt?: Operand<V>;
  readonly lte?: Operand<V>;
  readonly contains?: unknown;
  readonly in?: unknown;
  readonly notIn?: unknown;
  readonly isNull?: boolean;
};

export type WhereShorthand<T = Record<string, unknown>> = unknown extends T
  ? RowWhere<Record<string, unknown>>
  : RowWhere<T>;

type RowWhere<T> = {
  readonly and?: readonly WhereShorthand<T>[];
  readonly or?: readonly WhereShorthand<T>[];
  readonly not?: WhereShorthand<T>;
} & ("subject" extends keyof T
  ? {
      readonly [K in keyof T as Exclude<K, "subject">]?: FieldWhere<T[K]>;
    } & { readonly subject?: SubjectWhere | FieldWhere<T["subject"]> }
  : {
      readonly [K in keyof T]?: FieldWhere<T[K]>;
    } & {
      /**
       * Holds only when the resolver checked the session live (`liveSession:
       * true`).
       */
      readonly subject?: SubjectWhere;
    });

type SubjectWhere = { readonly session: { readonly live: true } };

type FieldWhere<V> = V | FieldOperator<V> | { readonly ref: string };

function hasClockKey(raw: unknown): raw is { readonly clock: unknown } {
  return raw !== null && typeof raw === "object" && "clock" in raw;
}

// A wire clock names its duration in any ISO 8601 spelling; the policy keeps
// the canonical one, so a changed duration is a changed policy.
function toClock(raw: { readonly clock: unknown }): ConditionClock {
  const duration: unknown = Reflect.get(raw, "duration");
  const canonical =
    typeof duration === "string" ? canonicalDuration(duration) : undefined;
  if (raw.clock === "now" && duration === undefined) {
    return freezeDeep({ clock: "now" as const });
  }
  if (
    (raw.clock === "after" || raw.clock === "before") &&
    canonical !== undefined
  ) {
    return freezeDeep({ clock: raw.clock, duration: canonical });
  }
  throw new TypeError(
    "PermDock: a clock is { clock: 'now' } or { clock: 'after' | 'before', duration } with an ISO 8601 duration",
  );
}

function toValue(raw: unknown): ConditionValue {
  if (isSubjectRef(raw) || isConditionRef(raw)) {
    return freezeDeep({ ref: raw.ref });
  }
  if (raw instanceof Date) {
    return freezeDeep({ date: raw.toISOString() });
  }
  if (isConditionDate(raw)) {
    return freezeDeep({ date: raw.date });
  }
  if (hasClockKey(raw)) {
    return toClock(raw);
  }
  if (Array.isArray(raw)) {
    return raw.map((item) => toValue(item));
  }
  if (
    raw === null ||
    typeof raw === "string" ||
    typeof raw === "number" ||
    typeof raw === "boolean"
  ) {
    return raw;
  }
  throw new Error("PermDock: unsupported condition value");
}

function containsClock(value: unknown): boolean {
  return Array.isArray(value)
    ? value.some((item) => containsClock(item))
    : hasClockKey(value);
}

function flatten(
  op: "and" | "or",
  conditions: readonly Condition[],
): readonly Condition[] {
  const out: Condition[] = [];
  for (const condition of conditions) {
    if (condition.op === op) {
      out.push(...condition.conditions);
    } else {
      out.push(condition);
    }
  }
  return out;
}

function collapse(condition: Condition): Condition {
  if (condition.op === "and" || condition.op === "or") {
    const flat = flatten(condition.op, condition.conditions).map(collapse);
    if (flat.length === 0) {
      throw new Error(`PermDock: empty ${condition.op} condition`);
    }
    const single = sole(flat);
    if (single !== undefined) {
      return single;
    }
    return freezeDeep({ op: condition.op, conditions: flat });
  }
  if (condition.op === "not") {
    return freezeDeep({ op: "not", condition: collapse(condition.condition) });
  }
  if (condition.op === "sqlFunction") {
    return freezeDeep({
      op: "sqlFunction",
      name: condition.name,
      args: condition.args,
      ...(condition.set === undefined ? {} : { set: condition.set }),
      twin: collapse(condition.twin),
    });
  }
  return freezeDeep(condition);
}

function fieldCondition(field: string, raw: unknown): Condition {
  assertSafeKey(field, "condition field");
  if (isCondition(raw) && (raw.op === "opaque" || raw.op === "sqlFunction")) {
    return raw.op === "sqlFunction" ? normalizeSqlFunction(raw) : raw;
  }
  if (
    raw !== null &&
    typeof raw === "object" &&
    !isSubjectRef(raw) &&
    !isConditionRef(raw) &&
    !isConditionDate(raw) &&
    !Array.isArray(raw) &&
    !(raw instanceof Date)
  ) {
    const keys = ownKeys(raw);
    if (keys.length === 1 && keys[0] !== undefined && FIELD_OPS.has(keys[0])) {
      const op = keys[0];
      // SAFETY: raw is a non-null, non-array object checked above; op is one of its own keys.
      const value = (raw as Record<string, unknown>)[op];
      if (op === "isNull") {
        if (typeof value !== "boolean") {
          throw new TypeError("PermDock: isNull requires a boolean");
        }
        return collapse({ op: "isNull", field, value });
      }
      if (
        (op === "in" || op === "notIn" || op === "contains") &&
        containsClock(value)
      ) {
        throw new TypeError(
          `PermDock: a clock is compared with eq, ne, gt, gte, lt or lte, not ${op}`,
        );
      }
      if (op === "in" || op === "notIn") {
        if (isSubjectRef(value) || isConditionRef(value)) {
          return collapse({ op, field, value: { ref: value.ref } });
        }
        if (!Array.isArray(value)) {
          throw new TypeError(
            `PermDock: ${op} requires an array or subject reference`,
          );
        }
        return collapse({
          op,
          field,
          value: value.map((item) => toValue(item)),
        });
      }
      // SAFETY: op is in FIELD_OPS and isNull, in and notIn returned above, so it is a comparison op.
      return collapse({
        op: op as "eq" | "ne" | "gt" | "gte" | "lt" | "lte" | "contains",
        field,
        value: toValue(value),
      });
    }
  }
  return collapse({ op: "eq", field, value: toValue(raw) });
}

function normalizeSqlFunction(input: {
  readonly name: string;
  readonly args?: readonly SqlFunctionArg[];
  readonly set?: unknown;
  readonly twin: unknown;
}): Condition {
  assertSqlFunctionName(input.name);
  const args = input.args ?? [];
  for (const arg of args) {
    assertSqlFunctionArg(arg);
  }
  if (input.set !== undefined) {
    assertSqlFunctionSet(input.set);
  }
  if (isCondition(input.twin) && input.twin.op === "sqlFunction") {
    throw new Error("PermDock: sqlFunction twin must not nest sqlFunction");
  }
  const twin = isCondition(input.twin)
    ? collapse(input.twin)
    : normalizeWhere(input.twin);
  assertPortableTwin(twin);
  return freezeDeep({
    op: "sqlFunction" as const,
    name: input.name,
    args,
    ...(input.set === undefined ? {} : { set: input.set }),
    twin,
  });
}

/**
 * `{ session: … }` under `subject`; any other value is a comparison on a
 * `subject` field.
 */
function isSubjectCondition(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.hasOwn(value, "session")
  );
}

function subjectCondition(value: Readonly<Record<string, unknown>>): Condition {
  const session = value["session"];
  if (
    ownKeys(value).length !== 1 ||
    session === null ||
    typeof session !== "object" ||
    ownKeys(session).length !== 1 ||
    Reflect.get(session, "live") !== true
  ) {
    throw new TypeError(
      "PermDock: a subject condition is { subject: { session: { live: true } } }",
    );
  }
  return freezeDeep({ op: "liveSession" as const });
}

export function normalizeWhere(input: unknown): Condition {
  if (isCondition(input)) {
    if (input.op === "sqlFunction") {
      return collapse(normalizeSqlFunction(input));
    }
    return collapse(input);
  }
  if (
    input !== null &&
    typeof input === "object" &&
    "sql" in input &&
    "fingerprint" in input &&
    typeof input.sql === "string"
  ) {
    // SAFETY: sql is checked to be a string above; fingerprint is only checked to be present.
    return opaque({
      sql: (input as { readonly sql: string; readonly fingerprint: string })
        .sql,
      fingerprint: (input as { readonly fingerprint: string }).fingerprint,
    });
  }
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("PermDock: condition must be an object");
  }
  const parts: Condition[] = [];
  for (const key of Object.keys(input)) {
    // SAFETY: input is a non-null, non-array object checked above; key is one of its own keys.
    const value = (input as Record<string, unknown>)[key];
    if (key === "and") {
      if (!Array.isArray(value)) {
        throw new TypeError("PermDock: and requires an array");
      }
      parts.push(
        collapse({ op: "and", conditions: value.map(normalizeWhere) }),
      );
      continue;
    }
    if (key === "or") {
      if (!Array.isArray(value)) {
        throw new TypeError("PermDock: or requires an array");
      }
      parts.push(collapse({ op: "or", conditions: value.map(normalizeWhere) }));
      continue;
    }
    if (key === "not") {
      parts.push(collapse({ op: "not", condition: normalizeWhere(value) }));
      continue;
    }
    if (key === "subject" && isSubjectCondition(value)) {
      parts.push(subjectCondition(value));
      continue;
    }
    parts.push(fieldCondition(key, value));
  }
  if (parts.length === 0) {
    throw new Error("PermDock: empty condition");
  }
  const single = sole(parts);
  if (single !== undefined) {
    return single;
  }
  return collapse({ op: "and", conditions: parts });
}
