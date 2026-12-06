import type { Condition, SqlFunctionArg } from "./ast.ts";

import { isRecord } from "../core/compact.ts";
import { assertSafeKey } from "../core/paths.ts";
import { isSqlFunctionField } from "./ast.ts";

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/u;

export function assertSqlFunctionName(name: string): void {
  const parts = name.split(".");
  if (parts.length === 0 || parts.length > 2) {
    throw new Error(
      `PermDock: sqlFunction name '${name}' is not a SQL identifier`,
    );
  }
  for (const part of parts) {
    if (!IDENT.test(part)) {
      throw new Error(
        `PermDock: sqlFunction name '${name}' is not a SQL identifier`,
      );
    }
    assertSafeKey(part, "sqlFunction name");
  }
}

export function assertSqlFunctionArg(arg: SqlFunctionArg): void {
  if (isSqlFunctionField(arg)) {
    assertSafeKey(arg.field, "sqlFunction argument field");
  }
}

/**
 * The set form's column: a plain SQL identifier, because the generator quotes
 * it as one column name rather than walking a dotted path.
 */
export function assertSqlFunctionSet(
  value: unknown,
): asserts value is { readonly column: string } {
  if (!isRecord(value)) {
    throw new TypeError(
      "PermDock: sqlFunction set must be { column: '<column>' }",
    );
  }
  const keys = Object.keys(value);
  const column = value["column"];
  if (keys.length !== 1 || keys[0] !== "column" || typeof column !== "string") {
    throw new TypeError(
      "PermDock: sqlFunction set must be { column: '<column>' }",
    );
  }
  assertSafeKey(column, "sqlFunction set column");
  if (!IDENT.test(column)) {
    throw new Error(
      `PermDock: sqlFunction set column '${column}' is not a SQL identifier`,
    );
  }
}

export function assertPortableTwin(condition: Condition, depth = 0): void {
  /* v8 ignore next 3 */
  if (depth > 32) {
    throw new Error("PermDock: sqlFunction twin is nested too deeply");
  }
  switch (condition.op) {
    case "opaque":
      throw new Error("PermDock: sqlFunction twin must not be opaque");
    case "sqlFunction":
      throw new Error("PermDock: sqlFunction twin must not nest sqlFunction");
    case "related":
      throw new Error(
        "PermDock: sqlFunction twin must not read the relation graph",
      );
    case "and":
    case "or":
      for (const child of condition.conditions) {
        assertPortableTwin(child, depth + 1);
      }
      break;
    case "not":
      assertPortableTwin(condition.condition, depth + 1);
      break;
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
    case "liveSession":
      break;
    default: {
      const exhaustive: never = condition;
      /* v8 ignore next */
      return exhaustive;
    }
  }
}
