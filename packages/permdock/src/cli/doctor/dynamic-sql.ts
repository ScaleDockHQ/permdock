import { join } from "node:path";

import type { DoctorFiles, DoctorFinding } from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";
import type { SqlStatement } from "./sql.ts";

import { nodeFiles } from "../shared/doctor-files.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { group } from "../sql/statements.ts";
import { supabaseConfig, supabaseConfigName } from "../supabase-config.ts";
import {
  API_SCHEMAS,
  IDENT,
  NAME,
  createdFunctions,
  isSupabase,
  migrationStatements,
  revokedExecute,
  schemaOf,
  unquote,
} from "./sql.ts";

/** Parameter names Splinter 0031 and 0032 treat as SQL text on their own. */
const SQL_PARAMETER_NAMES = new Set([
  "sql",
  "query",
  "queries",
  "stmt",
  "statement",
  "command",
  "cmd",
  "sql_text",
  "sql_query",
  "sql_string",
  "query_text",
  "query_string",
  "raw_sql",
  "raw_query",
]);

const TEXT_TYPE =
  /^(?:pg_catalog\.)?(?:text|varchar|character\s+varying)(?:\s*\(\s*\d+\s*\))?(?:\s*\[\s*\])?$/iu;

const GRANT_EXECUTE = new RegExp(
  String.raw`^grant\s+(?:all(?:\s+privileges)?|execute)\s+on\s+(?:function|routine)\s+${NAME}\s*(?:\([^)]*\))?\s+to\s+([\s\S]+?)(?:\s+with\s+grant\s+option)?$`,
  "iu",
);
const GRANT_ALL_FUNCTIONS = new RegExp(
  String.raw`^(?:alter\s+default\s+privileges\s+(?:for\s+role\s+\S+\s+)?in\s+schema\s+${IDENT}\s+)?grant\s+(?:all(?:\s+privileges)?|execute)\s+on\s+(?:all\s+)?(?:functions|routines)(?:\s+in\s+schema\s+${IDENT})?\s+to\s+([\s\S]+?)(?:\s+with\s+grant\s+option)?$`,
  "iu",
);

/**
 * Roles each `grant` statement gives `execute` to, per function key or
 * `schema.*`.
 */
function grantedExecute(
  statements: readonly SqlStatement[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const granted = new Map<string, Set<string>>();
  const add = (key: string, roles: string): void => {
    const set = granted.get(key) ?? new Set<string>();
    for (const role of roles.split(",")) {
      set.add(unquote(role.trim()));
    }
    granted.set(key, set);
  };
  for (const statement of statements) {
    const one = GRANT_EXECUTE.exec(statement.text);
    if (one !== null) {
      add(tableKey(group(one, 1)), group(one, 2));
      continue;
    }
    const all = GRANT_ALL_FUNCTIONS.exec(statement.text);
    if (all !== null) {
      const schema = all[1] ?? all[2];
      add(`${schema === undefined ? "*" : unquote(schema)}.*`, group(all, 3));
    }
  }
  return granted;
}

/** Splits `text` at the commas outside parentheses and quotes. */
function splitTopLevel(text: string): readonly string[] {
  const parts: string[] = [];
  let depth = 0;
  let quoted = false;
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === "'") {
      quoted = !quoted;
    } else if (!quoted && char === "(") {
      depth += 1;
    } else if (!quoted && char === ")") {
      depth -= 1;
    } else if (!quoted && depth === 0 && char === ",") {
      parts.push(text.slice(start, index));
      start = index + 1;
    }
  }
  parts.push(text.slice(start));
  return parts.map((part) => part.trim()).filter((part) => part !== "");
}

/**
 * The text parameters a function takes as input, by lower-case name (or `$n`
 * for an unnamed one) with their position among the inputs.
 */
function textParameters(
  head: string,
): readonly { readonly name: string; readonly position: number }[] {
  const open = head.indexOf("(");
  if (open < 0) {
    return [];
  }
  let depth = 0;
  let close = -1;
  for (let index = open; index < head.length; index += 1) {
    if (head[index] === "(") {
      depth += 1;
    } else if (head[index] === ")") {
      depth -= 1;
      if (depth === 0) {
        close = index;
        break;
      }
    }
  }
  if (close < 0) {
    return [];
  }
  const out: { name: string; position: number }[] = [];
  let position = 0;
  for (const raw of splitTopLevel(head.slice(open + 1, close))) {
    const declaration = raw.replace(/\s+(?:default\s+|=\s*)[\s\S]*$/iu, "");
    const mode = /^(in|out|inout|variadic)\s+/iu.exec(declaration);
    const kind = mode?.[1]?.toLowerCase() ?? "in";
    const rest =
      mode === null ? declaration : declaration.slice(mode[0].length);
    if (kind === "out") {
      continue;
    }
    position += 1;
    const named = /^("[^"]+"|[A-Za-z_]\w*)\s+([\s\S]+)$/u.exec(rest);
    const type = named !== null && !TEXT_TYPE.test(rest) ? named[2] : rest;
    const name =
      named !== null && !TEXT_TYPE.test(rest)
        ? unquote(group(named, 1))
        : `$${String(position)}`;
    if (type !== undefined && TEXT_TYPE.test(type.trim())) {
      out.push({ name, position });
    }
  }
  return out;
}

function escapeRegExp(text: string): string {
  return text.replaceAll(/[.*+?^${}()|[\]\\]/gu, String.raw`\$&`);
}

/**
 * A PL/pgSQL body with comments and string literals blanked, `using` clauses
 * dropped, and every place `parameter` is quoted (`quote_ident`,
 * `quote_literal`, `quote_nullable`, or a `%I` or `%L` slot of a simple
 * `format` call) replaced with `null`.
 */
function executableBody(body: string, parameter: RegExp): string {
  const formatted = body.replaceAll(
    /\bformat\s*\(\s*'((?:[^']|'')*)'((?:\s*,\s*[^,()]+)*)\s*\)/giu,
    (call: string, format: string, args: string) => {
      const slots = [...format.matchAll(/%(%|[-0-9]*([sIL]))/giu)]
        .filter((slot) => slot[1] !== "%")
        .map((slot) => slot[2]?.toLowerCase() ?? "s");
      if (/%\d+\$/u.test(format)) {
        return call;
      }
      const values = args
        .split(",")
        .slice(1)
        .map((value, index) =>
          (slots[index] === "i" || slots[index] === "l") &&
          new RegExp(`^\\s*${parameter.source}\\s*$`, "u").test(value)
            ? " null"
            : value,
        );
      return `format('${format}',${values.join(",")})`;
    },
  );
  return formatted
    .replaceAll(/\$([a-z_]*)\$[\s\S]*?\$\1\$/gu, "''")
    .replaceAll(/'(?:[^']|'')*'/gu, "''")
    .replaceAll(/\busing\s[^;]*/gu, "")
    .replaceAll(
      new RegExp(
        String.raw`quote_(?:ident|literal|nullable)\s*\(\s*${parameter.source}\s*\)`,
        "gu",
      ),
      "null",
    );
}

/** Whether an `execute` statement of `body` uses a word matching `name`. */
function executesWith(body: string, name: string): boolean {
  return new RegExp(
    String.raw`\bexecute\b[^;]*[^a-z0-9_$]${name}(?:[^a-z0-9_]|$)`,
    "u",
  ).test(body);
}

/**
 * How a function body runs a text parameter as SQL: `direct` when the parameter
 * (or a variable assigned from it) reaches an `execute` statement, `named` when
 * only its name says it is SQL and the body executes something, `undefined`
 * otherwise. The same reading as Splinter 0031 and 0032.
 */
function dynamicSqlUse(
  head: string,
  text: string,
):
  | { readonly direct: boolean; readonly parameters: readonly string[] }
  | undefined {
  const parameters = textParameters(head);
  const bodies = [...text.matchAll(/\$([A-Za-z_]*)\$([\s\S]*?)\$\1\$/gu)].map(
    (match) => (match[2] ?? "").toLowerCase().replaceAll(/--[^\n]*/gu, ""),
  );
  const body = bodies.join("\n");
  if (parameters.length === 0 || !/\bexecute\b/u.test(body)) {
    return undefined;
  }
  let direct = false;
  const used: string[] = [];
  for (const parameter of parameters) {
    const pattern = new RegExp(
      `(?:${escapeRegExp(parameter.name)}|\\$${String(parameter.position)})`,
      "u",
    );
    const cleaned = executableBody(body, pattern);
    let uses = executesWith(cleaned, pattern.source);
    if (!uses) {
      const assigned = new RegExp(
        String.raw`(?:([a-z_][a-z0-9_]*)\s+(?:text|varchar(?:\(\d+\))?|character\s+varying(?:\(\d+\))?)|([a-z_][a-z0-9_]*))\s*:=([^;]*[^a-z0-9_$])?${pattern.source}(?:[^a-z0-9_]|$)`,
        "gu",
      );
      uses = [...cleaned.matchAll(assigned)].some((match) => {
        const variable = match[1] ?? match[2];
        return variable !== undefined && executesWith(cleaned, variable);
      });
    }
    if (uses) {
      direct = true;
      used.push(parameter.name);
    } else if (
      SQL_PARAMETER_NAMES.has(parameter.name) &&
      /\bexecute\b/u.test(cleaned)
    ) {
      used.push(parameter.name);
    }
  }
  return used.length === 0
    ? undefined
    : { direct, parameters: used.toSorted() };
}

/**
 * PD140: a PL/pgSQL function in a schema the Data API exposes that `anon` or
 * `authenticated` may execute, and that runs a text parameter as SQL. PostgREST
 * serves it at `/rest/v1/rpc/<name>`, so a caller sends the statement. Splinter
 * 0031 and 0032 report the same function in a live database.
 */
export function pd140(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly DoctorFinding[] {
  if (!isSupabase(files, cwd, config)) {
    return [];
  }
  const exposed = new Set<string>(
    files.exists(join(cwd, supabaseConfigName(cwd)))
      ? (supabaseConfig(cwd).apiSchemas ?? API_SCHEMAS)
      : API_SCHEMAS,
  );
  const statements = migrationStatements(files, cwd, config);
  const revoked = revokedExecute(statements);
  const granted = grantedExecute(statements);
  const findings: DoctorFinding[] = [];
  for (const fn of createdFunctions(statements)) {
    const schema = schemaOf(fn.key);
    if (!exposed.has(schema) || !/\blanguage\s+'?plpgsql\b/iu.test(fn.head)) {
      continue;
    }
    const use = dynamicSqlUse(fn.head, fn.text);
    if (use === undefined) {
      continue;
    }
    const keys = [fn.key, `${schema}.*`, "*.*"];
    const from = new Set(keys.flatMap((key) => [...(revoked.get(key) ?? [])]));
    const to = new Set(keys.flatMap((key) => [...(granted.get(key) ?? [])]));
    // Postgres grants `public` on create; Supabase's default privileges add
    // `anon` and `authenticated` in `public`.
    const holds = (role: string): boolean =>
      to.has(role) ||
      (!from.has(role) && (role === "public" || schema === "public"));
    const callers = ["anon", "authenticated"].filter(
      (role) => holds(role) || holds("public"),
    );
    if (callers.length === 0) {
      continue;
    }
    const definer = /\bsecurity\s+definer\b/iu.test(fn.head);
    findings.push({
      code: "PD140",
      severity: definer && use.direct ? "error" : "warning",
      message: `${fn.file}:${String(fn.line)} ${definer ? "security definer" : "security invoker"} function ${fn.key} runs SQL passed in ${use.parameters.join(", ")}, and ${callers.join(" and ")} can call it through /rest/v1/rpc/${fn.key.slice(schema.length + 1)}`,
      fix: `revoke execute on function ${fn.key}(…) from public, ${callers.join(", ")}; or replace the statement with fixed SQL and pass values through execute … using`,
    });
  }
  return findings;
}
