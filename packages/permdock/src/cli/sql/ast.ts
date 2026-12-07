import type { parse } from "pgsql-parser";

import type { StatementRange } from "./statements.ts";

import { isRecord } from "../../core/compact.ts";
import { memoParse } from "./memo.ts";
import { statementRanges } from "./statements.ts";

/** One statement of a SQL file: its parse node and where it sits in the text. */
export interface SqlNode {
  /** The node kind, such as `CreatePolicyStmt` or `IndexStmt`. */
  readonly kind: string;
  /** The node libpg_query returned for the kind. */
  readonly node: Readonly<Record<string, unknown>>;
  /** String index of the first character, past leading comments and white space. */
  readonly start: number;
  /** String index just past the last character, before the `;`. */
  readonly end: number;
  /** 1-based line of `start`. */
  readonly line: number;
  /** The source text of `start` to `end`. */
  readonly text: string;
}

/**
 * Maps the byte offsets libpg_query reports onto string indices, so every range
 * this layer returns indexes the JavaScript string. It stays while the CLI
 * parses with pgsql-parser; supabase-community/pg-parser#43 asks pg-parser for
 * string indices, which would remove it if the CLI moves to pg-parser.
 */
export function charIndex(text: string): (byte: number) => number {
  if (Buffer.byteLength(text) === text.length) {
    return (byte) => byte;
  }
  const map: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const code = text.codePointAt(index) ?? 0;
    const size = Buffer.byteLength(String.fromCodePoint(code));
    for (let byte = 0; byte < size; byte += 1) {
      map.push(index);
    }
    if (code > 0xff_ff) {
      index += 1;
    }
  }
  map.push(text.length);
  return (byte) => map[byte] ?? text.length;
}

/** The index of the first character that is neither white space nor a comment. */
function skipTrivia(text: string, from: number, to: number): number {
  let at = from;
  while (at < to) {
    const char = text[at];
    if (char !== undefined && /\s/u.test(char)) {
      at += 1;
    } else if (char === "-" && text[at + 1] === "-") {
      const end = text.indexOf("\n", at);
      at = end === -1 || end > to ? to : end + 1;
    } else if (char === "/" && text[at + 1] === "*") {
      let depth = 1;
      let cursor = at + 2;
      while (cursor < to && depth > 0) {
        if (text[cursor] === "/" && text[cursor + 1] === "*") {
          depth += 1;
          cursor += 2;
        } else if (text[cursor] === "*" && text[cursor + 1] === "/") {
          depth -= 1;
          cursor += 2;
        } else {
          cursor += 1;
        }
      }
      at = cursor;
    } else {
      break;
    }
  }
  return at;
}

/**
 * Loads libpg_query on the first parse, not at import: the RLS generator
 * imports this layer, and a cold `permdock generate` that parses no SQL
 * measured 60 to 160 ms slower and 30 to 110 MB larger with the static import.
 */
async function libpgParse(text: string): ReturnType<typeof parse> {
  const parser = await import("pgsql-parser");
  return parser.parse(text);
}

/**
 * Parses a SQL file into statements with typed nodes and string ranges. Inside
 * a `withSqlMemo` run a text is parsed once and every caller shares the nodes,
 * so callers never change them.
 *
 * @throws {SqlSyntaxError} When libpg_query rejects the file; it names the line
 *   and column.
 */
export function parseSqlFile(text: string): Promise<readonly SqlNode[]> {
  return memoParse(text, parseNodes);
}

async function parseNodes(text: string): Promise<readonly SqlNode[]> {
  let result: Awaited<ReturnType<typeof parse>>;
  try {
    result = await libpgParse(text);
  } catch (error) {
    throw syntaxError(text, error);
  }
  const at = charIndex(text);
  const nodes: SqlNode[] = [];
  let line = 1;
  let counted = 0;
  for (const entry of result.stmts ?? []) {
    const wrapper: unknown = entry.stmt;
    if (!isRecord(wrapper)) {
      continue;
    }
    const kind = Object.keys(wrapper)[0];
    const node = kind === undefined ? undefined : wrapper[kind];
    if (kind === undefined || !isRecord(node)) {
      continue;
    }
    const from = at(entry.stmt_location ?? 0);
    const to =
      entry.stmt_len === undefined || entry.stmt_len === 0
        ? text.length
        : at((entry.stmt_location ?? 0) + entry.stmt_len);
    const start = skipTrivia(text, from, to);
    let end = to;
    while (end > start && /\s/u.test(text[end - 1] ?? "x")) {
      end -= 1;
    }
    if (text[end - 1] === ";") {
      end -= 1;
    }
    for (let cursor = counted; cursor < start; cursor += 1) {
      if (text[cursor] === "\n") {
        line += 1;
      }
    }
    counted = start;
    nodes.push({ kind, node, start, end, line, text: text.slice(start, end) });
  }
  return nodes;
}

/**
 * `parseSqlFile`, except that a file libpg_query rejects is split on `;` and
 * every statement it accepts is kept, so one bad statement in a migration does
 * not hide the rest. `rejected` holds the statements it refused.
 */
export async function parseSqlStatements(
  text: string,
): Promise<{
  readonly nodes: readonly SqlNode[];
  readonly rejected: readonly StatementRange[];
}> {
  try {
    return { nodes: await parseSqlFile(text), rejected: [] };
  } catch (error) {
    if (!(error instanceof SqlSyntaxError)) {
      throw error;
    }
  }
  const nodes: SqlNode[] = [];
  const rejected: StatementRange[] = [];
  for (const range of statementRanges(text)) {
    let parsed: readonly SqlNode[];
    try {
      parsed = await parseSqlFile(text.slice(range.start, range.end));
    } catch (error) {
      if (error instanceof SqlSyntaxError) {
        rejected.push(range);
        continue;
      }
      throw error;
    }
    for (const node of parsed) {
      nodes.push({
        ...node,
        start: node.start + range.start,
        end: node.end + range.start,
        line: node.line + range.line - 1,
      });
    }
  }
  return { nodes, rejected };
}

/** The statements of `parseSqlStatements`, without the rejected ones. */
export async function parseSqlLenient(
  text: string,
): Promise<readonly SqlNode[]> {
  return (await parseSqlStatements(text)).nodes;
}

/** A relation as the parser read it: names keep the case Postgres folds them to. */
export interface SqlRelation {
  /** `undefined` when the statement names no schema. */
  readonly schema: string | undefined;
  readonly name: string;
  /** `p` permanent, `u` unlogged, `t` temporary. */
  readonly persistence: string;
}

/** The `RangeVar` node of `relation`, or `undefined` for another value. */
export function readRelation(relation: unknown): SqlRelation | undefined {
  if (!isRecord(relation) || typeof relation["relname"] !== "string") {
    return undefined;
  }
  return {
    schema:
      typeof relation["schemaname"] === "string"
        ? relation["schemaname"]
        : undefined,
    name: relation["relname"],
    persistence:
      typeof relation["relpersistence"] === "string"
        ? relation["relpersistence"]
        : "p",
  };
}

/** `String` nodes' values, in order; another node gives nothing. */
export function stringValues(list: unknown): readonly string[] {
  return (Array.isArray(list) ? list : []).flatMap((item: unknown) => {
    const string: unknown = isRecord(item) ? item["String"] : undefined;
    return isRecord(string) && typeof string["sval"] === "string"
      ? [string["sval"]]
      : [];
  });
}

/** The command a `create policy` names; `all` when it names none. */
export type PolicyCommand = "all" | "select" | "insert" | "update" | "delete";

/** A `create policy` statement as its parse node states it. */
export interface SqlPolicy {
  readonly name: string;
  /** `public` when the statement names no schema. */
  readonly schema: string;
  readonly table: string;
  readonly command: PolicyCommand;
  readonly permissive: boolean;
  /** Role names, `public` for `to public` or none. */
  readonly roles: readonly string[];
  /** The `using` expression node, when the policy has one. */
  readonly using?: unknown;
  /** The `with check` expression node, when the policy has one. */
  readonly check?: unknown;
}

const POLICY_COMMANDS: ReadonlySet<string> = new Set([
  "all",
  "select",
  "insert",
  "update",
  "delete",
]);

export function isPolicyCommand(value: unknown): value is PolicyCommand {
  return typeof value === "string" && POLICY_COMMANDS.has(value);
}

/** The policy a `CreatePolicyStmt` declares, or `undefined` for another node. */
export function readPolicy(statement: SqlNode): SqlPolicy | undefined {
  if (statement.kind !== "CreatePolicyStmt") {
    return undefined;
  }
  const { node } = statement;
  const relation = node["table"];
  if (!isRecord(relation) || typeof relation["relname"] !== "string") {
    return undefined;
  }
  const roles = (Array.isArray(node["roles"]) ? node["roles"] : []).flatMap(
    (role: unknown) => {
      const spec: unknown = isRecord(role) ? role["RoleSpec"] : undefined;
      if (!isRecord(spec)) {
        return [];
      }
      return typeof spec["rolename"] === "string"
        ? [spec["rolename"]]
        : spec["roletype"] === "ROLESPEC_PUBLIC"
          ? ["public"]
          : [];
    },
  );
  return {
    name: typeof node["policy_name"] === "string" ? node["policy_name"] : "",
    schema:
      typeof relation["schemaname"] === "string"
        ? relation["schemaname"]
        : "public",
    table: relation["relname"],
    command: isPolicyCommand(node["cmd_name"]) ? node["cmd_name"] : "all",
    permissive: node["permissive"] === true,
    roles: roles.length === 0 ? ["public"] : roles,
    ...(node["qual"] === undefined ? {} : { using: node["qual"] }),
    ...(node["with_check"] === undefined ? {} : { check: node["with_check"] }),
  };
}

const SIGNATURE_MODES = new Set([
  "FUNC_PARAM_DEFAULT",
  "FUNC_PARAM_IN",
  "FUNC_PARAM_INOUT",
  "FUNC_PARAM_VARIADIC",
]);

function typeName(argType: unknown): string {
  if (!isRecord(argType) || !Array.isArray(argType["names"])) {
    return "";
  }
  const name = argType["names"]
    .map((part: unknown) =>
      isRecord(part) && isRecord(part["String"])
        ? String(part["String"]["sval"])
        : "",
    )
    .join(".");
  const bounds = Array.isArray(argType["arrayBounds"])
    ? argType["arrayBounds"].length
    : 0;
  return `${name}${"[]".repeat(bounds)}`;
}

/**
 * The input argument types of a `create function` or `create procedure`, as
 * written: `["text", "uuid[]"]`. Output and `table` columns are not part of the
 * signature.
 */
export function functionArgTypes(
  statement: SqlNode,
): readonly string[] | undefined {
  if (statement.kind !== "CreateFunctionStmt") {
    return undefined;
  }
  const parameters = statement.node["parameters"];
  return (Array.isArray(parameters) ? parameters : []).flatMap(
    (item: unknown) => {
      const parameter: unknown = isRecord(item)
        ? item["FunctionParameter"]
        : undefined;
      return isRecord(parameter) &&
        SIGNATURE_MODES.has(String(parameter["mode"]))
        ? [typeName(parameter["argType"])]
        : [];
    },
  );
}

/** A function call inside an expression node. */
export interface SqlCall {
  /** The qualified name parts, lower case: `["auth", "uid"]`. */
  readonly name: readonly string[];
  /** The `FuncCall` node. */
  readonly node: Readonly<Record<string, unknown>>;
  /** Whether a scalar subquery or `in (select ...)` holds the call. */
  readonly inSubquery: boolean;
}

/** Every `FuncCall` under `expr`, in source order. */
export function sqlCalls(expr: unknown): readonly SqlCall[] {
  const out: SqlCall[] = [];
  const visit = (value: unknown, inSubquery: boolean): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item, inSubquery);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [key, child] of Object.entries(value)) {
      if (key === "FuncCall" && isRecord(child)) {
        const parts = Array.isArray(child["funcname"]) ? child["funcname"] : [];
        out.push({
          name: parts.flatMap((part: unknown) => {
            const string: unknown = isRecord(part) ? part["String"] : undefined;
            return isRecord(string) && typeof string["sval"] === "string"
              ? [string["sval"].toLowerCase()]
              : [];
          }),
          node: child,
          inSubquery,
        });
      }
      visit(child, inSubquery || key === "SubLink");
    }
  };
  visit(expr, false);
  return out;
}

/** A parse failure with the position libpg_query reported. */
export class SqlSyntaxError extends Error {
  public readonly line: number;
  public readonly column: number;

  public constructor(message: string, line: number, column: number) {
    super(`${message} (line ${String(line)}, column ${String(column)})`);
    this.name = "SqlSyntaxError";
    this.line = line;
    this.column = column;
  }
}

function syntaxError(text: string, error: unknown): SqlSyntaxError {
  const details: unknown = isRecord(error) ? error["sqlDetails"] : undefined;
  const cursor =
    isRecord(details) && typeof details["cursorPosition"] === "number"
      ? details["cursorPosition"]
      : 0;
  // `cursorPosition` is a 0-based character offset, unlike the byte offsets of
  // statement locations.
  const before = text.slice(0, cursor);
  const line = before.split("\n").length;
  const column = before.length - before.lastIndexOf("\n");
  const message =
    isRecord(details) && typeof details["message"] === "string"
      ? details["message"]
      : error instanceof Error
        ? error.message
        : "invalid SQL";
  return new SqlSyntaxError(message, line, column);
}

/** The index just past the `;` that ends a statement, and one newline after it. */
function afterTerminator(text: string, end: number): number {
  let at = end;
  while (at < text.length && /[^\S\n]/u.test(text[at] ?? "x")) {
    at += 1;
  }
  if (text[at] === ";") {
    at += 1;
  }
  while (at < text.length && /[^\S\n]/u.test(text[at] ?? "x")) {
    at += 1;
  }
  return text[at] === "\n" ? at + 1 : at;
}

/**
 * `text` without the statements `predicate` selects, each with its `;` and line
 * break.
 */
export function removeStatements(
  text: string,
  statements: readonly SqlNode[],
  predicate: (statement: SqlNode) => boolean,
): string {
  let out = "";
  let cursor = 0;
  for (const statement of statements) {
    if (!predicate(statement)) {
      continue;
    }
    out += text.slice(cursor, statement.start);
    cursor = afterTerminator(text, statement.end);
  }
  return out + text.slice(cursor);
}

/** `text` with one statement's source replaced by `sql` (its `;` stays). */
export function replaceStatement(
  text: string,
  statement: SqlNode,
  sql: string,
): string {
  return text.slice(0, statement.start) + sql + text.slice(statement.end);
}
