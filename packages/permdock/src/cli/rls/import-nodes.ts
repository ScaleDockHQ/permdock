import { createHash } from "node:crypto";
import { deparse, parse } from "pgsql-parser";

import type { ConditionClock } from "../../conditions/ast.ts";
import type { ConditionValue, SqlFunctionArg } from "../../index.ts";
import type { RlsFunctionMapping } from "../types.ts";

import { canonicalDuration } from "../../conditions/clock.ts";
import { isRecord } from "../../core/compact.ts";
import { USER_ID_HELPER } from "../sql/subject.ts";

export type PgNode = Record<string, unknown>;

export function asNode(value: unknown): PgNode | undefined {
  return isRecord(value) ? value : undefined;
}

export function stringVal(value: unknown): string | undefined {
  const node = asNode(value);
  if (node === undefined) {
    return undefined;
  }
  const inner = asNode(node["String"]);
  if (inner !== undefined) {
    if (typeof inner["sval"] === "string") {
      return inner["sval"];
    }
    if (typeof inner["str"] === "string") {
      return inner["str"];
    }
  }
  if (typeof node["str"] === "string") {
    return node["str"];
  }
  if (typeof node["sval"] === "string") {
    return node["sval"];
  }
  return undefined;
}

export function unwrap(value: unknown): unknown {
  const node = asNode(value);
  if (node === undefined) {
    return value;
  }
  const cast = asNode(node["TypeCast"]);
  if (cast !== undefined) {
    return unwrap(cast["arg"]);
  }
  return value;
}

export function columnName(value: unknown): string | undefined {
  const node = asNode(unwrap(value));
  const ref = asNode(node?.["ColumnRef"]);
  const fields = ref?.["fields"];
  if (!Array.isArray(fields) || fields.length === 0) {
    return undefined;
  }
  return stringVal(fields.at(-1));
}

export function funcName(value: unknown): string | undefined {
  const node = asNode(unwrap(value));
  const call = asNode(node?.["FuncCall"]);
  const names = call?.["funcname"];
  if (!Array.isArray(names) || names.length === 0) {
    return undefined;
  }
  return names.map((item) => stringVal(item) ?? "").join(".");
}

/**
 * The expression of a scalar `(select <expr>)`, the InitPlan form generate
 * writes.
 */
export function scalarSubselect(value: unknown): unknown {
  const sub = asNode(asNode(unwrap(value))?.["SubLink"]);
  const select = asNode(asNode(sub?.["subselect"])?.["SelectStmt"]);
  const targets = select?.["targetList"];
  if (!Array.isArray(targets) || targets[0] === undefined) {
    return undefined;
  }
  return asNode(asNode(targets[0])?.["ResTarget"])?.["val"];
}

export function isAuthUid(value: unknown): boolean {
  const inner = scalarSubselect(value);
  if (inner !== undefined) {
    return isAuthUid(inner);
  }
  const name = funcName(value);
  return (
    name === "auth.uid" ||
    name === "auth.user_id" ||
    name === "uid" ||
    name === "user_id" ||
    name?.split(".").at(-1) === USER_ID_HELPER
  );
}

export function isCurrentSettingUserId(value: unknown): boolean {
  const inner = scalarSubselect(value);
  if (inner !== undefined) {
    return isCurrentSettingUserId(inner);
  }
  const name = funcName(value);
  if (name !== "current_setting") {
    return false;
  }
  const node = asNode(unwrap(value));
  const args = asNode(node?.["FuncCall"])?.["args"];
  if (!Array.isArray(args) || args[0] === undefined) {
    return false;
  }
  const literal = constValue(args[0]);
  return typeof literal === "string" && literal.endsWith(".user_id");
}

export function constValue(value: unknown): ConditionValue | undefined {
  const node = asNode(unwrap(value));
  const constant = asNode(node?.["A_Const"]);
  if (constant === undefined) {
    return undefined;
  }
  if (constant["isnull"] === true) {
    return null;
  }
  const sval = asNode(constant["sval"]);
  if (sval !== undefined && typeof sval["sval"] === "string") {
    return sval["sval"];
  }
  if (typeof constant["sval"] === "string") {
    return constant["sval"];
  }
  // The parser omits a protobuf default, so `0` and `false` arrive as `{}`.
  const ival = asNode(constant["ival"]);
  if (ival !== undefined) {
    const number = ival["ival"] ?? 0;
    return typeof number === "number" ? number : undefined;
  }
  if (typeof constant["ival"] === "number") {
    return constant["ival"];
  }
  const boolval = asNode(constant["boolval"]);
  if (boolval !== undefined) {
    const flag = boolval["boolval"] ?? false;
    return typeof flag === "boolean" ? flag : undefined;
  }
  if (typeof constant["boolval"] === "boolean") {
    return constant["boolval"];
  }
  return undefined;
}

function selectFromTable(selectNode: unknown): string | undefined {
  const select = asNode(asNode(selectNode)?.["SelectStmt"]);
  const from = select?.["fromClause"];
  if (!Array.isArray(from) || from[0] === undefined) {
    return undefined;
  }
  const range = asNode(asNode(from[0])?.["RangeVar"]);
  const relname = range?.["relname"];
  return typeof relname === "string" ? relname : undefined;
}

function sublinkSelect(
  value: unknown,
  kinds: ReadonlySet<string | number>,
): unknown {
  const node = asNode(unwrap(value));
  const sub = asNode(node?.["SubLink"]);
  if (sub === undefined) {
    return undefined;
  }
  const kind = sub["subLinkType"];
  // SAFETY: Set.has only compares by identity, so a kind of any other type just misses.
  if (kind === undefined || !kinds.has(kind as string | number)) {
    return undefined;
  }
  return selectFromTable(sub["subselect"]) === undefined
    ? undefined
    : sub["subselect"];
}

/**
 * A membership subquery: `exists (select … from t …)`, where the row
 * correlation sits inside the `where`, or `col in (select … from t …)` and `col
 * = any (select … from t …)`, where `col` is the row field.
 */
export type MembershipSubquery = {
  readonly select: unknown;
  readonly table: string;
  /**
   * The policy row's column on the outer side of `in` / `any`; absent for
   * `exists`.
   */
  readonly field?: string;
};

const EXISTS: ReadonlySet<string | number> = new Set<string | number>([
  "EXISTS_SUBLINK",
  0,
]);
const IN_OR_ANY: ReadonlySet<string | number> = new Set<string | number>([
  "ANY_SUBLINK",
  "IN_SUBLINK",
  2,
]);

function subquery(
  select: unknown,
  field: string | undefined,
): MembershipSubquery | undefined {
  const table = selectFromTable(select);
  if (table === undefined) {
    return undefined;
  }
  return field === undefined ? { select, table } : { select, table, field };
}

export function membershipSubquery(
  value: unknown,
): MembershipSubquery | undefined {
  const node = asNode(unwrap(value));
  const exists = sublinkSelect(value, EXISTS);
  if (exists !== undefined) {
    return subquery(exists, undefined);
  }
  const sub = asNode(node?.["SubLink"]);
  const anyDirect = sublinkSelect(value, IN_OR_ANY);
  if (anyDirect !== undefined) {
    return subquery(anyDirect, columnName(sub?.["testexpr"]));
  }
  const expr = asNode(node?.["A_Expr"]);
  if (expr === undefined) {
    return undefined;
  }
  const right = unwrap(expr["rexpr"]);
  const existsRight = sublinkSelect(right, EXISTS);
  if (existsRight !== undefined) {
    return subquery(existsRight, undefined);
  }
  const anyRight = sublinkSelect(right, IN_OR_ANY);
  if (anyRight !== undefined) {
    return subquery(anyRight, columnName(expr["lexpr"]));
  }
  if (Array.isArray(expr["rexpr"]) && expr["rexpr"][0] !== undefined) {
    return subquery(expr["rexpr"][0], columnName(expr["lexpr"]));
  }
  return undefined;
}

/** The `where` clause of a `select` node. */
export function selectWhere(selectNode: unknown): unknown {
  return asNode(asNode(selectNode)?.["SelectStmt"])?.["whereClause"];
}

export function operatorName(value: unknown): string | undefined {
  const node = asNode(unwrap(value));
  const expr = asNode(node?.["A_Expr"]);
  const names = expr?.["name"];
  if (!Array.isArray(names) || names[0] === undefined) {
    return undefined;
  }
  return stringVal(names[0]);
}

export function boolOp(value: unknown): "and" | "or" | "not" | undefined {
  const node = asNode(unwrap(value));
  const expr = asNode(node?.["BoolExpr"]);
  const op = expr?.["boolop"];
  if (op === "AND_EXPR" || op === 0) {
    return "and";
  }
  if (op === "OR_EXPR" || op === 1) {
    return "or";
  }
  if (op === "NOT_EXPR" || op === 2) {
    return "not";
  }
  return undefined;
}

export function functionLookupName(
  name: string,
  functions: Readonly<Record<string, RlsFunctionMapping>> | undefined,
): RlsFunctionMapping | undefined {
  if (functions === undefined) {
    return undefined;
  }
  if (functions[name] !== undefined) {
    return functions[name];
  }
  const short = name.includes(".")
    ? name.slice(name.lastIndexOf(".") + 1)
    : name;
  return functions[short];
}

export function argFromNode(value: unknown): SqlFunctionArg | undefined {
  const field = columnName(value);
  if (field !== undefined) {
    return { field };
  }
  if (isAuthUid(value) || isCurrentSettingUserId(value)) {
    return { ref: "principal.id" };
  }
  return constValue(value);
}

export function asStmts(parsed: unknown): readonly unknown[] {
  if (Array.isArray(parsed)) {
    return parsed;
  }
  const node = asNode(parsed);
  if (Array.isArray(node?.["stmts"])) {
    return node["stmts"];
  }
  return [];
}

export async function fingerprintSql(sql: string): Promise<string> {
  try {
    const parsed = await parse(`SELECT 1 WHERE (${sql})`);
    const deparsed = await deparse(parsed);
    return createHash("sha256").update(deparsed).digest("hex").slice(0, 16);
  } catch {
    return createHash("sha256")
      .update(sql.replaceAll(/\s+/gu, " ").trim().toLowerCase())
      .digest("hex")
      .slice(0, 16);
  }
}

export function nodeStmt(first: PgNode | undefined): unknown {
  const raw = asNode(first?.["RawStmt"]);
  if (raw !== undefined) {
    return raw["stmt"];
  }
  return first?.["stmt"];
}

export function jwtClaim(value: unknown): string | undefined {
  const node = asNode(unwrap(value));
  const expr = asNode(node?.["A_Expr"]);
  if (expr === undefined) {
    return undefined;
  }
  const name = operatorName(node);
  if ((name !== "->>" && name !== "->") || !isJwtCall(expr["lexpr"])) {
    return undefined;
  }
  const claim = constValue(expr["rexpr"]);
  return typeof claim === "string" ? claim : undefined;
}

/**
 * `auth.jwt()` / `auth.session()`, bare or as a scalar `(select …)`; a column's
 * `->>` is row data, not a claim.
 */
function isJwtCall(value: unknown): boolean {
  const inner = scalarSubselect(value);
  if (inner !== undefined) {
    return isJwtCall(inner);
  }
  const name = funcName(value);
  return name === "auth.jwt" || name === "auth.session";
}

const INTERVAL_UNIT: Readonly<Record<string, string>> = {
  year: "Y",
  years: "Y",
  yr: "Y",
  yrs: "Y",
  mon: "M",
  mons: "M",
  month: "M",
  months: "M",
  week: "W",
  weeks: "W",
  day: "D",
  days: "D",
  hour: "H",
  hours: "H",
  hr: "H",
  hrs: "H",
  min: "m",
  mins: "m",
  minute: "m",
  minutes: "m",
  sec: "S",
  secs: "S",
  second: "S",
  seconds: "S",
};

const CLOCK_TIME = /^(\d+):(\d{2})(?::(\d{2}(?:\.\d{1,3})?))?$/u;

/**
 * The ISO 8601 duration of a Postgres interval literal such as `1 day`, `24
 * hours`, `1 year 2 mons` or `02:30:00`; `undefined` for a negative or
 * unrecognised one.
 */
function intervalDuration(text: string): string | undefined {
  const date: Record<string, number> = {};
  const time: Record<string, number> = {};
  const tokens = text.trim().toLowerCase().split(/\s+/u);
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? "";
    const clockTime = CLOCK_TIME.exec(token);
    if (clockTime !== null) {
      time["H"] = (time["H"] ?? 0) + Number(clockTime[1]);
      time["m"] = (time["m"] ?? 0) + Number(clockTime[2]);
      time["S"] = (time["S"] ?? 0) + Number(clockTime[3] ?? 0);
      continue;
    }
    const unit = INTERVAL_UNIT[tokens[index + 1] ?? ""];
    if (!/^\d+$/u.test(token) || unit === undefined) {
      return undefined;
    }
    index += 1;
    const into =
      unit === "Y" || unit === "M" || unit === "W" || unit === "D"
        ? date
        : time;
    into[unit] = (into[unit] ?? 0) + Number(token);
  }
  const iso =
    `P${date["Y"] ?? 0}Y${date["M"] ?? 0}M${date["W"] ?? 0}W${date["D"] ?? 0}D` +
    `T${time["H"] ?? 0}H${time["m"] ?? 0}M${time["S"] ?? 0}S`;
  return canonicalDuration(iso);
}

function isNow(value: unknown): boolean {
  const inner = scalarSubselect(value);
  if (inner !== undefined) {
    return isNow(inner);
  }
  const node = asNode(unwrap(value));
  const name = funcName(node);
  if (
    name === "now" ||
    name === "pg_catalog.now" ||
    name === "transaction_timestamp" ||
    name === "pg_catalog.transaction_timestamp"
  ) {
    const args = asNode(node?.["FuncCall"])?.["args"];
    return !Array.isArray(args) || args.length === 0;
  }
  const svf = asNode(node?.["SQLValueFunction"])?.["op"];
  return svf === "SVFOP_CURRENT_TIMESTAMP" || svf === 10;
}

function intervalOf(value: unknown): string | undefined {
  const node = asNode(value);
  const cast = asNode(node?.["TypeCast"]);
  const names = asNode(cast?.["typeName"])?.["names"];
  if (!Array.isArray(names) || stringVal(names.at(-1)) !== "interval") {
    return undefined;
  }
  const text = constValue(cast?.["arg"]);
  return typeof text === "string" ? intervalDuration(text) : undefined;
}

/**
 * The clock a SQL expression reads: `now()` (or `current_timestamp`), and
 * `now() + interval '…'` or `now() - interval '…'`, which `clock.after` and
 * `clock.before` compile to. `undefined` for anything else.
 */
export function clockFromNode(value: unknown): ConditionClock | undefined {
  const inner = scalarSubselect(value);
  if (inner !== undefined) {
    return clockFromNode(inner);
  }
  if (isNow(value)) {
    return { clock: "now" };
  }
  const expr = asNode(asNode(unwrap(value))?.["A_Expr"]);
  const op = operatorName(value);
  if (expr === undefined || (op !== "+" && op !== "-")) {
    return undefined;
  }
  const left = expr["lexpr"];
  const right = expr["rexpr"];
  const duration = isNow(left)
    ? intervalOf(right)
    : op === "+" && isNow(right)
      ? intervalOf(left)
      : undefined;
  if (duration === undefined) {
    return undefined;
  }
  return { clock: op === "+" ? "after" : "before", duration };
}
