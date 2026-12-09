import type { Scope } from "../core/scopes.ts";
import type { Subject } from "../core/subject.ts";
import type {
  Condition,
  ConditionValue,
  MemberOfParent,
  RelatedCondition,
} from "./ast.ts";

import { isReadonlyArray } from "../core/compact.ts";
import { expiredAt } from "../core/expiry.ts";
import { sameId } from "../core/ids.ts";
import { ownGet } from "../core/paths.ts";
import { resolveScope, scopeList, tenantOf } from "../core/scopes.ts";
import { epochSeconds } from "../core/time.ts";
import {
  isConditionClock,
  isConditionDate,
  isConditionRef,
  parentHop,
} from "./ast.ts";
import { clockInstant } from "./clock.ts";
import { isoInstant } from "./instant.ts";
import { resolveConditionRef } from "./refs.ts";

function resolveRef(ref: string, subject: Subject): unknown {
  return resolveConditionRef(ref, subject);
}

function unwrap(value: ConditionValue, subject: Subject, now: number): unknown {
  if (isConditionRef(value)) {
    return resolveRef(value.ref, subject);
  }
  if (isConditionClock(value)) {
    const instant = clockInstant(value, now);
    return instant === undefined ? undefined : new Date(instant);
  }
  if (isConditionDate(value)) {
    // Row values from an ORM arrive as `Date`, so both sides compare as one.
    return new Date(isoInstant(value.date) ?? Number.NaN);
  }
  if (isReadonlyArray(value)) {
    return value.map((item) => unwrap(item, subject, now));
  }
  return value;
}

function instantOf(value: unknown): number | undefined {
  if (value instanceof Date) {
    const time = value.getTime();
    return Number.isNaN(time) ? undefined : time;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value === "string") {
    return isoInstant(value);
  }
  return undefined;
}

// Instants only when one side is a Date (a row value or a date literal);
// otherwise same-type primitives only, so '2' never equals 2 or 'user-2'.
function comparablePair(
  left: unknown,
  right: unknown,
): readonly [string | number | boolean, string | number | boolean] | undefined {
  if (left instanceof Date || right instanceof Date) {
    const a = instantOf(left);
    const b = instantOf(right);
    return a === undefined || b === undefined ? undefined : [a, b];
  }
  const kind = typeof left;
  if (
    kind === typeof right &&
    (kind === "string" || kind === "number" || kind === "boolean")
  ) {
    // SAFETY: kind is typeof both sides and was checked to be string, number or boolean above.
    return [
      left as string | number | boolean,
      right as string | number | boolean,
    ];
  }
  return undefined;
}

type CompareOp = "eq" | "ne" | "gt" | "gte" | "lt" | "lte";

// A bare `YYYY-MM-DD` row value is a `date` column: SQL compares it with the
// UTC day of the clock, so the clock is cut to that day here too.
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/u;

function compare(
  op: CompareOp,
  left: unknown,
  right: unknown,
  clocked = false,
): boolean {
  if (
    left === undefined ||
    left === null ||
    right === undefined ||
    right === null
  ) {
    return false;
  }
  const comparable = comparablePair(
    left,
    clocked &&
      typeof left === "string" &&
      DATE_ONLY.test(left) &&
      right instanceof Date
      ? new Date(
          Date.UTC(
            right.getUTCFullYear(),
            right.getUTCMonth(),
            right.getUTCDate(),
          ),
        )
      : right,
  );
  if (comparable === undefined) {
    return false;
  }
  const [a, b] = comparable;
  switch (op) {
    case "eq":
      return a === b;
    case "ne":
      return a !== b;
    case "gt":
      return a > b;
    case "gte":
      return a >= b;
    case "lt":
      return a < b;
    case "lte":
      return a <= b;
    default: {
      const unhandled: never = op;
      return unhandled;
    }
  }
}

function contains(left: unknown, right: unknown): boolean {
  if (
    left === undefined ||
    left === null ||
    right === undefined ||
    right === null
  ) {
    return false;
  }
  if (typeof left === "string" && typeof right === "string") {
    return left.includes(right);
  }
  if (Array.isArray(left)) {
    return left.includes(right);
  }
  return false;
}

function inList(left: unknown, right: unknown): boolean {
  if (left === undefined || left === null || !Array.isArray(right)) {
    return false;
  }
  return right.includes(left);
}

function matchesParentHop(
  data: object,
  parents: readonly MemberOfParent[] | undefined,
  on: { readonly resource: string; readonly id: string },
): boolean {
  for (const parent of parents ?? []) {
    const hop = parentHop(parent);
    if (hop.resource !== undefined && hop.resource !== on.resource) {
      continue;
    }
    if (sameId(ownGet(data, hop.field), on.id)) {
      return true;
    }
  }
  return false;
}

function evaluateMemberOf(
  condition: Extract<Condition, { readonly op: "memberOf" }>,
  data: unknown,
  subject: Subject,
  now: number,
  scopes: readonly Scope[],
): boolean {
  if (data === null || typeof data !== "object") {
    return false;
  }
  const rowValue = ownGet(data, condition.field);
  if (rowValue === undefined || rowValue === null) {
    return false;
  }
  const memberships = subject.principal?.memberships ?? [];
  const wanted = new Set(condition.roles);
  const active =
    subject.principal?.tenant === "" ? undefined : subject.principal?.tenant;
  const scope =
    condition.scope === "resource"
      ? undefined
      : resolveScope(scopes, condition.scope);
  if (condition.scope !== "resource" && scope === undefined) {
    return false;
  }
  for (const membership of memberships) {
    if (expiredAt(membership, now)) {
      continue;
    }
    if (wanted.size > 0 && !membership.roles.some((role) => wanted.has(role))) {
      continue;
    }
    if (scope !== undefined) {
      if (membership.scope !== scope || !sameId(membership.id, rowValue)) {
        continue;
      }
      // With an active tenant, only memberships inside it count.
      const tenant = tenantOf(membership, scopes);
      if (active !== undefined && tenant !== undefined && tenant !== active) {
        continue;
      }
      return true;
    }
    if (membership.on === undefined) {
      continue;
    }
    if (
      condition.resource !== undefined &&
      membership.on.resource !== condition.resource
    ) {
      if (matchesParentHop(data, condition.parents, membership.on)) {
        return true;
      }
      continue;
    }
    if (sameId(membership.on.id, rowValue)) {
      return true;
    }
    if (matchesParentHop(data, condition.parents, membership.on)) {
      return true;
    }
  }
  return false;
}

/** Answers a `related` node on one row; without one, `related` never matches. */
export type RelatedResolver = (
  condition: RelatedCondition,
  data: unknown,
) => boolean;

/**
 * Called for each `opaque` node reached. The node evaluates to `false`, so a
 * caller that must not let `not(opaque)` match records the call and fails.
 */
export type OpaqueHook = () => void;

export function evaluateCondition(
  condition: Condition,
  data: unknown,
  subject: Subject,
  now: number = epochSeconds(),
  scopes: readonly Scope[] = scopeList(undefined),
  related?: RelatedResolver,
  onOpaque?: OpaqueHook,
): boolean {
  switch (condition.op) {
    case "and":
      return condition.conditions.every((child) =>
        evaluateCondition(child, data, subject, now, scopes, related, onOpaque),
      );
    case "or":
      return condition.conditions.some((child) =>
        evaluateCondition(child, data, subject, now, scopes, related, onOpaque),
      );
    case "not":
      return !evaluateCondition(
        condition.condition,
        data,
        subject,
        now,
        scopes,
        related,
        onOpaque,
      );
    case "isNull": {
      if (data === null || typeof data !== "object") {
        return false;
      }
      const value = ownGet(data, condition.field);
      const isNull = value === null || value === undefined;
      return condition.value ? isNull : !isNull;
    }
    case "in":
    case "notIn": {
      if (data === null || typeof data !== "object") {
        return false;
      }
      const left = ownGet(data, condition.field);
      const right = unwrap(condition.value, subject, now);
      const matched = inList(left, right);
      return condition.op === "in"
        ? matched
        : !matched && left !== undefined && left !== null;
    }
    case "contains": {
      if (data === null || typeof data !== "object") {
        return false;
      }
      return contains(
        ownGet(data, condition.field),
        unwrap(condition.value, subject, now),
      );
    }
    case "eq":
    case "ne":
    case "gt":
    case "gte":
    case "lt":
    case "lte": {
      if (condition.field === "_" && condition.op === "eq") {
        return condition.value === true;
      }
      if (data === null || typeof data !== "object") {
        return false;
      }
      return compare(
        condition.op,
        ownGet(data, condition.field),
        unwrap(condition.value, subject, now),
        isConditionClock(condition.value),
      );
    }
    case "memberOf":
      return evaluateMemberOf(condition, data, subject, now, scopes);
    case "related":
      return related?.(condition, data) === true;
    case "sqlFunction":
      return evaluateCondition(
        condition.twin,
        data,
        subject,
        now,
        scopes,
        related,
        onOpaque,
      );
    case "opaque":
      onOpaque?.();
      return false;
    case "liveSession":
      return subject.liveSession === true;
    default: {
      const exhaustive: never = condition;
      /* v8 ignore next */
      return exhaustive;
    }
  }
}
