import { memoDerived } from "./memo.ts";

const IDENT_CHAR = /[\p{L}\p{N}_$\u0080-\uFFFF]/u;
const DOLLAR_TAG =
  /^\$(?:[\p{L}_\u0080-\uFFFF][\p{L}\p{N}_\u0080-\uFFFF]*)?\$/u;

/** The index just past a block comment that starts at `from`; they nest. */
function blockCommentEnd(sql: string, from: number): number {
  let depth = 1;
  let at = from + 2;
  while (at < sql.length && depth > 0) {
    if (sql[at] === "/" && sql[at + 1] === "*") {
      depth += 1;
      at += 2;
    } else if (sql[at] === "*" && sql[at + 1] === "/") {
      depth -= 1;
      at += 2;
    } else {
      at += 1;
    }
  }
  return at;
}

/**
 * The index just past a quoted run that opens at `from`. A doubled quote is an
 * escaped quote; a backslash escapes only when `backslash` is set (`E'..'`).
 */
function quotedEnd(
  sql: string,
  from: number,
  quote: string,
  backslash: boolean,
): number {
  let at = from + 1;
  while (at < sql.length) {
    if (backslash && sql[at] === "\\") {
      at += 2;
    } else if (sql[at] !== quote) {
      at += 1;
    } else if (sql[at + 1] === quote) {
      at += 2;
    } else {
      return at + 1;
    }
  }
  return sql.length;
}

/** The index just past a dollar-quoted body that opens at `from`, or -1. */
function dollarEnd(sql: string, from: number): number {
  if (IDENT_CHAR.test(sql[from - 1] ?? " ")) {
    return -1;
  }
  const tag = DOLLAR_TAG.exec(sql.slice(from, from + 80))?.[0];
  if (tag === undefined) {
    return -1;
  }
  const end = sql.indexOf(tag, from + tag.length);
  return end === -1 ? sql.length : end + tag.length;
}

/**
 * The statements of `sql` as `text` with comments blanked (same length, so
 * offsets hold) and the index of each `;` between them. A reader that knows
 * Postgres lexing: `--` inside a string is text, a doubled quote and a
 * backslash in an `E''` string escape a quote, `"a;b"` is one identifier,
 * dollar-quoted bodies nest nothing and block comments nest.
 */
function lex(sql: string): { readonly text: string; readonly cuts: number[] } {
  const parts: string[] = [];
  const cuts: number[] = [];
  let copied = 0;
  const blank = (from: number, to: number): void => {
    parts.push(
      sql.slice(copied, from),
      sql
        .slice(from, to)
        .split("\n")
        .map((line) => " ".repeat(line.length))
        .join("\n"),
    );
    copied = to;
  };
  let index = 0;
  while (index < sql.length) {
    const char = sql[index];
    const next = sql[index + 1];
    let end = -1;
    if (char === "-" && next === "-") {
      const eol = sql.indexOf("\n", index);
      end = eol === -1 ? sql.length : eol;
      blank(index, end);
    } else if (char === "/" && next === "*") {
      end = blockCommentEnd(sql, index);
      blank(index, end);
    } else if (char === "'") {
      const before = sql[index - 1];
      const escapes =
        (before === "E" || before === "e") &&
        !IDENT_CHAR.test(sql[index - 2] ?? " ");
      end = quotedEnd(sql, index, "'", escapes);
    } else if (char === '"') {
      end = quotedEnd(sql, index, '"', false);
    } else if (char === "$") {
      end = dollarEnd(sql, index);
    } else if (char === ";") {
      cuts.push(index);
    }
    index = end === -1 ? index + 1 : end;
  }
  parts.push(sql.slice(copied));
  return { text: parts.join(""), cuts };
}

export type StatementRange = {
  readonly line: number;
  /** Comments blanked, trimmed. */
  readonly text: string;
  /** Index of the statement's first character in the source. */
  readonly start: number;
  /** Index just past its `;`, or the end of the source. */
  readonly end: number;
};

/**
 * The statements of `sql` with their ranges. Inside a `withSqlMemo` run a text
 * is split once and every caller shares the result.
 */
export function statementRanges(sql: string): readonly StatementRange[] {
  return memoDerived("statement-ranges", sql, splitStatements);
}

function splitStatements(sql: string): readonly StatementRange[] {
  const { text, cuts } = lex(sql);
  const statements: StatementRange[] = [];
  // Statements arrive in order, so count newlines once instead of rescanning the prefix.
  let counted = 0;
  let line = 1;
  let start = 0;
  for (const end of [...cuts, text.length]) {
    const body = text.slice(start, end);
    const trimmed = body.trim();
    if (trimmed !== "") {
      const at = start + (body.length - body.trimStart().length);
      for (let cursor = counted; cursor < at; cursor += 1) {
        if (text[cursor] === "\n") {
          line += 1;
        }
      }
      counted = at;
      statements.push({
        line,
        text: trimmed,
        start: at,
        end: Math.min(end + 1, sql.length),
      });
    }
    start = end + 1;
  }
  return statements;
}

/**
 * Split on `;` outside strings, quoted identifiers, comments and dollar-quoted
 * bodies.
 */
export function sqlStatements(
  sql: string,
): readonly { readonly line: number; readonly text: string }[] {
  return statementRanges(sql).map(({ line, text }) => ({ line, text }));
}

/** Capture group `index` of a match, or '' when an optional group took no part. */
export function group(
  match: RegExpExecArray | RegExpMatchArray,
  index: number,
): string {
  return match[index] ?? "";
}

const VIEW =
  /^create\s+(?:or\s+replace\s+)?view\s+(?<name>\S+?)(?:\s+with\s*\((?<options>[^)]*)\))?\s+as\b/iu;
const PRIVILEGE =
  /^(?:grant|revoke)\s[\s\S]*?\son\s+(?<target>[\s\S]+?)\s+(?:to|from)\s/iu;
const UNDIFFED_TARGET =
  /^(?:schema|function|procedure|routine|all\s+(?:functions|procedures|routines)\s+in\s+schema)\s/iu;

/** Spaces, an optional line comment and the newline after a statement's `;`. */
const TRAILING = /^[ \t]*(?:--[^\n]*)?(?:\r?\n|$)/u;

function privilegeTable(target: string): string {
  return target.replace(/^table\s+/iu, "").trim();
}

/**
 * The statements `supabase db diff` drops, moved out of `sql`. A moved
 * statement keeps its inner comments; a comment after its `;` on the same line
 * goes with it.
 */
export function splitUndiffed(sql: string): {
  readonly kept: string;
  readonly moved: readonly string[];
} {
  const views = new Set<string>();
  const moved: string[] = [];
  const cuts: { readonly from: number; readonly to: number }[] = [];
  for (const { text, start, end } of statementRanges(sql)) {
    const view = VIEW.exec(text)?.groups;
    if (view !== undefined) {
      views.add(view["name"] ?? "");
      if (view["options"] !== undefined) {
        moved.push(
          `alter view ${view["name"] ?? ""} set (${view["options"]});`,
        );
      }
      continue;
    }
    const target = PRIVILEGE.exec(text)?.groups?.["target"];
    if (
      target !== undefined &&
      (UNDIFFED_TARGET.test(target) || views.has(privilegeTable(target)))
    ) {
      moved.push(sql.slice(start, end));
      const rest = TRAILING.exec(sql.slice(end))?.[0] ?? "";
      cuts.push({ from: start, to: end + rest.length });
    }
  }
  let kept = sql;
  for (const { from, to } of cuts.toReversed()) {
    kept = kept.slice(0, from) + kept.slice(to);
  }
  return { kept, moved };
}
