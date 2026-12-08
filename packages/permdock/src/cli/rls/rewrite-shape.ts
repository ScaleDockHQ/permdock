import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import type { PlannedFile } from "../core/files.ts";
import type { CommandResult } from "../core/result.ts";

import { dateAt } from "../../core/time.ts";
import { applyFiles, refuseDirty } from "../core/files.ts";
import { nextMigrationVersion } from "../core/output-files.ts";
import {
  indexLeads,
  indexLockNote,
  pathSources,
} from "../doctor/policy-rules.ts";
import { sqlFiles } from "../files.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import {
  SqlSyntaxError,
  charIndex,
  parseSqlFile,
  readPolicy,
} from "../sql/ast.ts";
import { quoteIdent } from "../sql/quote.ts";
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
          detail: `no index leads with ${item.column}; create index on ${table} (${item.column}) first, then run this again. ${indexLockNote(table, item.column)}`,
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
  /**
   * A new migration to write: one `alter policy` per rewritten policy, from the
   * state the files under `sql` leave, which stay as written.
   */
  readonly out?: string;
  /** For the suggested migration name; the current time by default. */
  readonly now?: Date;
};

/**
 * Folders of applied migration history: a database that ran a file there never
 * runs an edit of it, so a rewrite must be a new migration.
 */
const HISTORY_DIRS = MIGRATION_DIRS.filter((dir) => dir !== "supabase/schemas");

function inHistory(file: string): boolean {
  return HISTORY_DIRS.some((dir) => file === dir || file.startsWith(`${dir}/`));
}

/** `supabase/migrations/<next version>_permdock_policy_shape.sql`. */
function suggestedMigration(cwd: string, now: Date): string {
  const dir = "supabase/migrations";
  const abs = join(cwd, dir);
  const names = existsSync(abs) ? readdirSync(abs) : [];
  return `${dir}/${nextMigrationVersion(names, now)}_permdock_policy_shape.sql`;
}

type Clause = { readonly text: string };

/** One policy as the statements of the migrations leave it. */
type PolicyState = {
  readonly name: string;
  readonly table: string;
  readonly file: string;
  readonly line: number;
  readonly using?: Clause;
  readonly check?: Clause;
};

/**
 * The text inside `using (...)` and `with check (...)` of one `create policy`
 * or `alter policy` statement, found at parenthesis depth 0 outside strings and
 * comments.
 */
function clauseTexts(source: string): {
  readonly using?: string;
  readonly check?: string;
} {
  const out: { using?: string; check?: string } = {};
  let index = 0;
  while (index < source.length) {
    const char = source[index] ?? "";
    if (char === "'" || char === '"') {
      index = quotedEnd(source, index);
      continue;
    }
    if (char === "(") {
      const close = closeParen(source, index);
      index = close === -1 ? source.length : close;
      continue;
    }
    if (source.startsWith("--", index) || source.startsWith("/*", index)) {
      index = skipTrivia(source, index);
      continue;
    }
    const clause = /^(?:using|with\s+check)\b\s*/iu.exec(source.slice(index));
    if (clause === null || /\w/u.test(source[index - 1] ?? " ")) {
      index += 1;
      continue;
    }
    const open = skipTrivia(source, index + clause[0].length);
    const close = source[open] === "(" ? closeParen(source, open) : -1;
    if (close === -1) {
      index += clause[0].length;
      continue;
    }
    const inner = source.slice(open + 1, close - 1);
    if (/^using/iu.test(clause[0])) {
      out.using = inner;
    } else {
      out.check = inner;
    }
    index = close;
  }
  return out;
}

/** The index just past the quote that closes the one at `open`. */
function quotedEnd(text: string, open: number): number {
  const quote = text[open] ?? "";
  let close = text.indexOf(quote, open + 1);
  while (close !== -1 && text[close + 1] === quote) {
    close = text.indexOf(quote, close + 2);
  }
  return close === -1 ? text.length : close + 1;
}

const NAME_PART = String.raw`(?:"(?:[^"]|"")+"|[\w$]+)`;
const TABLE_NAME = String.raw`(${NAME_PART}(?:\s*\.\s*${NAME_PART})?)`;
const DROP_POLICY = new RegExp(
  String.raw`^drop\s+policy\s+(?:if\s+exists\s+)?(${NAME_PART})\s+on\s+${TABLE_NAME}`,
  "iu",
);
const RENAME_POLICY = new RegExp(
  String.raw`^alter\s+policy\s+(${NAME_PART})\s+on\s+${TABLE_NAME}\s+rename\s+to\s+(${NAME_PART})`,
  "iu",
);
const DROP_TABLE = new RegExp(
  String.raw`^drop\s+table\s+(?:if\s+exists\s+)?${TABLE_NAME}`,
  "iu",
);

function bare(name: string): string {
  return name.startsWith('"')
    ? name.slice(1, -1).replaceAll('""', '"')
    : name.toLowerCase();
}

function tableName(name: string): string {
  const parts = name.split(/\s*\.\s*(?=(?:"|[\w$]))/u).map(bare);
  return parts.length === 1 ? `public.${parts[0] ?? ""}` : parts.join(".");
}

/**
 * Every policy the statements of `sources` leave, in order: `create policy`
 * defines one, `alter policy` replaces the clauses it names or renames it, and
 * `drop policy` or `drop table` removes it.
 */
async function finalPolicies(
  sources: readonly { readonly file: string; readonly text: string }[],
): Promise<readonly PolicyState[]> {
  const states = new Map<string, PolicyState>();
  for (const source of sources) {
    for (const range of statementRanges(source.text)) {
      const statement = range.text.trimStart();
      const drop = DROP_POLICY.exec(statement);
      if (drop !== null) {
        states.delete(`${tableName(drop[2] ?? "")}:${bare(drop[1] ?? "")}`);
        continue;
      }
      const rename = RENAME_POLICY.exec(statement);
      if (rename !== null) {
        const table = tableName(rename[2] ?? "");
        const from = `${table}:${bare(rename[1] ?? "")}`;
        const state = states.get(from);
        states.delete(from);
        if (state !== undefined) {
          const name = bare(rename[3] ?? "");
          states.set(`${table}:${name}`, { ...state, name });
        }
        continue;
      }
      const dropTable = DROP_TABLE.exec(statement);
      if (dropTable !== null) {
        forgetTable(states, tableName(dropTable[1] ?? ""));
        continue;
      }
      if (!/^(?:create|alter)\s+policy\b/iu.test(statement)) {
        continue;
      }
      const text = source.text.slice(range.start, range.end);
      let nodes: Awaited<ReturnType<typeof parseSqlFile>>;
      try {
        nodes = await parseSqlFile(text);
      } catch (error) {
        if (error instanceof SqlSyntaxError) {
          continue;
        }
        throw error;
      }
      const node = nodes[0];
      const policy =
        node?.kind === "CreatePolicyStmt"
          ? readPolicy(node)
          : node?.kind === "AlterPolicyStmt"
            ? readPolicy({ ...node, kind: "CreatePolicyStmt" })
            : undefined;
      if (node === undefined || policy === undefined) {
        continue;
      }
      const table = `${policy.schema}.${policy.table}`;
      const key = `${table}:${policy.name}`;
      const clauses = clauseTexts(text);
      const earlier =
        node.kind === "AlterPolicyStmt" ? states.get(key) : undefined;
      if (node.kind === "AlterPolicyStmt" && earlier === undefined) {
        continue;
      }
      const using =
        clauses.using === undefined ? earlier?.using : { text: clauses.using };
      const check =
        clauses.check === undefined ? earlier?.check : { text: clauses.check };
      states.set(key, {
        name: policy.name,
        table,
        file: source.file,
        line: range.line,
        ...(using === undefined ? {} : { using }),
        ...(check === undefined ? {} : { check }),
      });
    }
  }
  return [...states.values()];
}

/** Forgets the policies of a dropped table; deleting while iterating is safe. */
function forgetTable(states: Map<string, PolicyState>, table: string): void {
  for (const key of states.keys()) {
    if (key.startsWith(`${table}:`)) {
      states.delete(key);
    }
  }
}

function quotedTable(table: string): string {
  return table
    .split(".")
    .map((part) => quoteIdent(part))
    .join(".");
}

/**
 * One `alter policy` per policy whose final clauses hold a rewritable
 * predicate, with the report rows; clauses without a rewrite are repeated as
 * they stand so the statement states the whole policy.
 */
async function alterStatements(
  states: readonly PolicyState[],
  schema: string,
  leads: IndexLeads,
): Promise<ShapeReport & { readonly statements: readonly string[] }> {
  const rewrites: ShapeRewrite[] = [];
  const skipped: ShapeSkip[] = [];
  const statements: string[] = [];
  for (const state of states) {
    if (state.using === undefined && state.check === undefined) {
      continue;
    }
    const head = `alter policy ${quoteIdent(state.name)} on ${quotedTable(state.table)}`;
    const body = [
      state.using === undefined ? "" : `\n  using (${state.using.text})`,
      state.check === undefined ? "" : `\n  with check (${state.check.text})`,
    ].join("");
    const result = await rewriteShapeSql(
      state.file,
      `${head}${body};`,
      schema,
      leads,
    );
    const place = { file: state.file, line: state.line };
    skipped.push(...result.skipped.map((item) => ({ ...item, ...place })));
    if (result.rewrites.length === 0) {
      continue;
    }
    rewrites.push(...result.rewrites.map((item) => ({ ...item, ...place })));
    statements.push(`-- ${state.file}:${String(state.line)}\n${result.text}`);
  }
  return { rewrites, skipped, statements };
}

const MIGRATION_HEADER = `-- permdock rls migrate --rewrite-shape: tenant predicates in the array form.
-- Each policy keeps its name, roles and command; only the clauses change.
-- col = any(array(select helper())) runs the helper once and lets the index
-- on col serve the array, where col in (select helper()) is a hashed SubPlan
-- filter that reads every row. The indexes must exist before this runs.
`;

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
  const history = sources.filter(
    (source) => !source.generated && inHistory(source.file),
  );
  if (input.out === undefined && history.length > 0) {
    const out = suggestedMigration(input.cwd, input.now ?? dateAt());
    return {
      code: 2,
      output: `rls migrate --rewrite-shape: ${history[0]?.file ?? input.sql} is applied migration history, and a database that already ran it never runs an edit of it. Write a new migration that alters each policy instead: permdock rls migrate --rewrite-shape --sql ${input.sql} --out ${out}`,
    };
  }
  if (input.out !== undefined) {
    return rewriteToMigration({ ...input, out: input.out }, root, sources);
  }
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

/**
 * `--out`: the policies the files under `--sql` leave, rewritten as one new
 * migration of `alter policy` statements. The files stay as written.
 */
async function rewriteToMigration(
  input: RewriteShapeInput & { readonly out: string },
  root: string,
  sources: readonly {
    readonly file: string;
    readonly text: string;
    readonly generated: boolean;
  }[],
): Promise<CommandResult> {
  const out = resolve(input.cwd, input.out);
  const indexSql = [
    ...sources.map((source) => source.text),
    ...sqlFiles(input.cwd, [...MIGRATION_DIRS])
      .filter((path) => !path.startsWith(root) && path !== out)
      .map((path) => readFileSync(path, "utf8")),
  ];
  const states = await finalPolicies(
    sources.filter(
      (source) => !source.generated && resolve(input.cwd, source.file) !== out,
    ),
  );
  const result = await alterStatements(
    states,
    input.schema,
    indexLeads(indexSql),
  );
  const report: ShapeReport = {
    rewrites: result.rewrites,
    skipped: result.skipped,
  };
  const name = relative(input.cwd, out);
  if (result.statements.length > 0 && input.write) {
    if (existsSync(out) && input.force !== true) {
      return {
        code: 2,
        output: `rls migrate --rewrite-shape --out: ${name} exists; name a new migration, or pass --force to replace it`,
      };
    }
    applyFiles(input.cwd, [
      {
        path: out,
        text: `${MIGRATION_HEADER}\n${result.statements.join("\n\n")}\n`,
      },
    ]);
  }
  const policies = result.statements.length;
  const summary =
    policies === 0
      ? `rls migrate --rewrite-shape: no policy to rewrite, so ${name} was not written; skipped ${String(report.skipped.length)}`
      : `rls migrate --rewrite-shape: ${input.write ? "wrote" : "would write"} ${String(policies)} alter policy statement(s) for ${String(report.rewrites.length)} predicate(s) to ${name}, skipped ${String(report.skipped.length)}${input.write ? "" : "; drop --dry-run to write it"}`;
  if (input.json) {
    return {
      code: 0,
      output: JSON.stringify({ ...report, out: name, policies }, undefined, 2),
    };
  }
  const lines = describe(report, input.write).split("\n").slice(0, -1);
  return { code: 0, output: [...lines, summary].join("\n") };
}
