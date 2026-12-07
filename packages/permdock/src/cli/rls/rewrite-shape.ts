import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import type { PlannedFile } from "../core/files.ts";
import type { CommandResult } from "../core/result.ts";

import { applyFiles, refuseDirty } from "../core/files.ts";
import { indexLeads, pathSources } from "../doctor/policy-rules.ts";
import { sqlFiles } from "../files.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import {
  SqlSyntaxError,
  charIndex,
  parseSqlFile,
  readPolicy,
} from "../sql/ast.ts";
import { statementRanges } from "../sql/statements.ts";
import { tenantPredicates } from "../sql/tenant-predicates.ts";

/** One tenant predicate `rls migrate --rewrite-shape` rewrote, or would. */
export type ShapeRewrite = {
  readonly file: string;
  readonly line: number;
  readonly table: string;
  readonly policy: string;
  readonly column: string;
  readonly from: string;
  readonly to: string;
};

/** Why a `col in (select helper())` was left as written. */
export type ShapeSkipReason = "no-index" | "not-plain" | "not-in" | "unparsed";

export type ShapeSkip = {
  readonly file: string;
  readonly line: number;
  readonly table: string;
  readonly policy: string;
  readonly column: string;
  readonly reason: ShapeSkipReason;
  readonly detail: string;
};

export type ShapeReport = {
  readonly rewrites: readonly ShapeRewrite[];
  readonly skipped: readonly ShapeSkip[];
};

/** The index just past the `)` that closes the `(` at `open`. */
function closeParen(text: string, open: number): number {
  let depth = 0;
  for (let index = open; index < text.length; index += 1) {
    const char = text[index];
    if (char === "'" || char === '"') {
      let close = text.indexOf(char, index + 1);
      while (close !== -1 && text[close + 1] === char) {
        close = text.indexOf(char, close + 2);
      }
      if (close === -1) {
        return -1;
      }
      index = close;
      continue;
    }
    if (char === "-" && text[index + 1] === "-") {
      const close = text.indexOf("\n", index);
      index = close === -1 ? text.length : close;
      continue;
    }
    if (char === "/" && text[index + 1] === "*") {
      const close = text.indexOf("*/", index + 2);
      index = close === -1 ? text.length : close + 1;
      continue;
    }
    if (char === "(") {
      depth += 1;
    } else if (char === ")") {
      depth -= 1;
      if (depth === 0) {
        return index + 1;
      }
    }
  }
  return -1;
}

/** Skips white space and comments from `at`. */
function skipTrivia(text: string, at: number): number {
  let index = at;
  for (;;) {
    while (index < text.length && /\s/u.test(text[index] ?? "")) {
      index += 1;
    }
    if (text.startsWith("--", index)) {
      const close = text.indexOf("\n", index);
      index = close === -1 ? text.length : close + 1;
      continue;
    }
    if (text.startsWith("/*", index)) {
      const close = text.indexOf("*/", index + 2);
      index = close === -1 ? text.length : close + 2;
      continue;
    }
    return index;
  }
}

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let at = text.indexOf("\n"); at !== -1 && at < index;) {
    line += 1;
    at = text.indexOf("\n", at + 1);
  }
  return line;
}

/** Leading columns of every index and key, per `schema.table`. */
export type IndexLeads = ReadonlyMap<string, ReadonlySet<string>>;

type Edit = {
  readonly start: number;
  readonly end: number;
  readonly to: string;
};

/**
 * Rewrites each `col in (select <schema>.<ids helper>(...))` in the policies of
 * one file to `col = any(array(select ...))`. The subquery's text, comments
 * included, moves into `array(...)` unchanged, and every other part of the
 * policy, extra conditions and `with check` included, stays as written. A
 * column no index leads with is skipped: without the index the array is a
 * filter that Postgres scans for every row, which is slower than the hash.
 */
export async function rewriteShapeSql(
  file: string,
  text: string,
  schema: string,
  leads: IndexLeads,
): Promise<ShapeReport & { readonly text: string }> {
  const rewrites: ShapeRewrite[] = [];
  const skipped: ShapeSkip[] = [];
  const edits: Edit[] = [];
  if (!/\bcreate\s+policy\b|\balter\s+policy\b/iu.test(text)) {
    return { rewrites, skipped, text };
  }
  for (const range of statementRanges(text)) {
    if (!/^(?:create|alter)\s+policy\b/iu.test(range.text)) {
      continue;
    }
    const source = text.slice(range.start, range.end);
    let nodes: Awaited<ReturnType<typeof parseSqlFile>>;
    try {
      nodes = await parseSqlFile(source);
    } catch (error) {
      if (error instanceof SqlSyntaxError) {
        skipped.push({
          file,
          line: range.line,
          table: "",
          policy: "",
          column: "",
          reason: "unparsed",
          detail: `the statement does not parse: ${error.message}`,
        });
        continue;
      }
      throw error;
    }
    const node = nodes[0];
    if (node === undefined) {
      continue;
    }
    const policy =
      node.kind === "CreatePolicyStmt"
        ? readPolicy(node)
        : node.kind === "AlterPolicyStmt"
          ? readPolicy({ ...node, kind: "CreatePolicyStmt" })
          : undefined;
    if (policy === undefined) {
      continue;
    }
    const table = `${policy.schema}.${policy.table}`.toLowerCase();
    const at = charIndex(source);
    const found = [
      ...tenantPredicates(policy.using, schema),
      ...tenantPredicates(policy.check, schema),
    ].filter((item) => item.form === "subquery");
    for (const item of found) {
      const start = item.location < 0 ? -1 : at(item.location);
      const line = lineOf(text, range.start + Math.max(start, 0));
      const base = {
        file,
        line,
        table,
        policy: policy.name,
        column: item.column,
      };
      if (!item.plain) {
        skipped.push({
          ...base,
          reason: "not-plain",
          detail: `the subquery does more than select ${item.helper}(...); rewrite it by hand as ${item.column} = any(array(<subquery>))`,
        });
        continue;
      }
      if (start < 0 || !/^in\b/iu.test(source.slice(start))) {
        skipped.push({
          ...base,
          reason: "not-in",
          detail: `the test is not written as in (select ...); rewrite it by hand as ${item.column} = any(array(select ${item.helper}(...)))`,
        });
        continue;
      }
      if (leads.get(table)?.has(item.column.toLowerCase()) !== true) {
        skipped.push({
          ...base,
          reason: "no-index",
          detail: `no index leads with ${item.column}; create index on ${table} (${item.column}) first, then run this again`,
        });
        continue;
      }
      const open = skipTrivia(source, start + 2);
      const close = source[open] === "(" ? closeParen(source, open) : -1;
      if (close === -1) {
        skipped.push({
          ...base,
          reason: "unparsed",
          detail: "the subquery could not be delimited; rewrite it by hand",
        });
        continue;
      }
      const inner = source.slice(open + 1, close - 1);
      const to = `= any(array(${inner}))`;
      edits.push({ start: range.start + start, end: range.start + close, to });
      rewrites.push({
        ...base,
        from: `${item.column} ${source.slice(start, close)}`,
        to: `${item.column} ${to}`,
      });
    }
  }
  let out = text;
  for (const edit of edits.toSorted((a, b) => b.start - a.start)) {
    out = `${out.slice(0, edit.start)}${edit.to}${out.slice(edit.end)}`;
  }
  return { rewrites, skipped, text: out };
}

export type RewriteShapeInput = {
  readonly cwd: string;
  /** SQL file or folder to rewrite. */
  readonly sql: string;
  /** `rls.schema`: the schema of the PermDock helpers. */
  readonly schema: string;
  readonly write: boolean;
  /** Rewrite files with uncommitted changes too. */
  readonly force?: boolean;
  readonly json: boolean;
};

function oneLine(text: string): string {
  return text.replaceAll(/\s+/gu, " ").trim();
}

function describe(report: ShapeReport, write: boolean): string {
  const lines: string[] = [];
  for (const item of report.rewrites) {
    lines.push(
      `--- ${item.file}:${String(item.line)} policy ${item.policy} on ${item.table}`,
      `- ${oneLine(item.from)}`,
      `+ ${oneLine(item.to)}`,
    );
  }
  for (const item of report.skipped) {
    lines.push(
      `skipped ${item.file}:${String(item.line)} policy ${item.policy} on ${item.table}: ${item.detail}`,
    );
  }
  const policies = new Set(
    report.rewrites.map((item) => `${item.file}:${item.table}:${item.policy}`),
  ).size;
  const files = new Set(report.rewrites.map((item) => item.file)).size;
  lines.push(
    `rls migrate --rewrite-shape: ${write ? "rewrote" : "would rewrite"} ${String(report.rewrites.length)} predicate(s) in ${String(policies)} policies in ${String(files)} file(s), skipped ${String(report.skipped.length)}${write ? "" : "; drop --dry-run to apply them"}`,
  );
  return lines.join("\n");
}

/**
 * `permdock rls migrate --rewrite-shape`: moves hand-written tenant predicates
 * from `col in (select helper())` to `col = any(array(select helper()))`. A dry
 * run unless `write`. Generated files are left to `permdock generate`.
 */
export async function runRewriteShape(
  input: RewriteShapeInput,
): Promise<CommandResult> {
  const root = resolve(input.cwd, input.sql);
  if (!existsSync(root)) {
    return {
      code: 2,
      output: `rls migrate --sql: ${input.sql} does not exist`,
    };
  }
  const sources = pathSources(input.cwd, [input.sql]);
  const indexSql = [
    ...sources.map((source) => source.text),
    ...sqlFiles(input.cwd, [...MIGRATION_DIRS])
      .filter((path) => !path.startsWith(root))
      .map((path) => readFileSync(path, "utf8")),
  ];
  const leads = indexLeads(indexSql);
  const rewrites: ShapeRewrite[] = [];
  const skipped: ShapeSkip[] = [];
  const writes: PlannedFile[] = [];
  for (const source of sources) {
    if (source.generated) {
      continue;
    }
    const result = await rewriteShapeSql(
      source.file,
      source.text,
      input.schema,
      leads,
    );
    rewrites.push(...result.rewrites);
    skipped.push(...result.skipped);
    if (input.write && result.text !== source.text) {
      writes.push({ path: resolve(input.cwd, source.file), text: result.text });
    }
  }
  if (writes.length > 0) {
    refuseDirty({
      command: "rls migrate --rewrite-shape",
      invocation: `rls migrate --rewrite-shape --sql ${input.sql}`,
      cwd: input.cwd,
      paths: writes.map((write) => write.path),
      force: input.force === true,
    });
    applyFiles(input.cwd, writes);
  }
  const report: ShapeReport = { rewrites, skipped };
  return {
    code: 0,
    output: input.json
      ? JSON.stringify(report, undefined, 2)
      : describe(report, input.write),
  };
}
