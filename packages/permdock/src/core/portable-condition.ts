import type { Condition, ConditionValue } from "../conditions/ast.ts";

import { isConditionClock } from "../conditions/ast.ts";
import { isRecord } from "./compact.ts";
import { isForbiddenKey, splitPath } from "./paths.ts";

const COMPARISONS: ReadonlySet<string> = new Set([
  "eq",
  "ne",
  "gt",
  "gte",
  "lt",
  "lte",
  "contains",
]);

function safePath(path: unknown): path is string {
  if (typeof path !== "string" || path.length === 0) {
    return false;
  }
  return splitPath(path).every((segment) => !isForbiddenKey(segment));
}

function portableValue(value: unknown): value is ConditionValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return true;
  }
  if (Array.isArray(value)) {
    return value.every(portableValue);
  }
  if (!isRecord(value)) {
    return false;
  }
  if (isConditionClock(value)) {
    return true;
  }
  const keys = Object.keys(value);
  if (keys.length !== 1) {
    return false;
  }
  if (keys[0] === "ref") {
    return safePath(value["ref"]);
  }
  return keys[0] === "date" && typeof value["date"] === "string";
}

/**
 * True for the portable subset only: no `opaque`, no `sqlFunction`, no unknown
 * op.
 */
export function isPortableCondition(value: unknown): value is Condition {
  if (!isRecord(value) || typeof value["op"] !== "string") {
    return false;
  }
  const op = value["op"];
  if (COMPARISONS.has(op)) {
    return safePath(value["field"]) && portableValue(value["value"]);
  }
  switch (op) {
    case "in":
    case "notIn":
      return (
        safePath(value["field"]) &&
        (Array.isArray(value["value"]) || isRecord(value["value"])) &&
        portableValue(value["value"])
      );
    case "isNull":
      return safePath(value["field"]) && typeof value["value"] === "boolean";
    case "and":
    case "or":
      return (
        Array.isArray(value["conditions"]) &&
        value["conditions"].every(isPortableCondition)
      );
    case "not":
      return isPortableCondition(value["condition"]);
    case "memberOf":
      return (
        (value["scope"] === "tenant" ||
          value["scope"] === "team" ||
          value["scope"] === "resource") &&
        safePath(value["field"]) &&
        Array.isArray(value["roles"]) &&
        value["roles"].every((item) => typeof item === "string") &&
        (value["resource"] === undefined ||
          typeof value["resource"] === "string") &&
        (value["parents"] === undefined ||
          (Array.isArray(value["parents"]) &&
            value["parents"].every(
              (parent) =>
                safePath(parent) ||
                (isRecord(parent) &&
                  safePath(parent["field"]) &&
                  typeof parent["resource"] === "string"),
            )))
      );
    default:
      return false;
  }
}
