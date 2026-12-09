import type { DoctorFiles, DoctorFinding } from "../shared/doctor-types.ts";
import type { PermDockConfig, RlsTable } from "../types.ts";

import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import { outFiles } from "../core/output-files.ts";
import { rel, sqlFiles } from "../files.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { nodeFiles } from "../shared/doctor-files.ts";
import { SqlSyntaxError, parseSqlFile, readPolicy } from "../sql/ast.ts";
import { taggedPolicyId, taggedPolicyIds } from "../sql/bsb-access.ts";
import { isBetterSupabaseModule } from "../sql/bsb-module.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { group, sqlStatements } from "../sql/statements.ts";
import { viaList } from "../sql/tables.ts";
import { permdockSchema } from "./schema-checks.ts";

/** One statement of a schema or migration file. */
type Statement = {
  readonly file: string;
  readonly line: number;
  readonly text: string;
  /** Written by `permdock generate --only rls`, or by an older release of it. */
  readonly generated: boolean;
};

type Policy = Statement & {
  readonly name: string;
  readonly table: string;
  readonly commands: readonly string[];
  readonly restrictive: boolean;
};

const NAME = String.raw`((?:"[^"]+"|\w+)(?:\s*\.\s*(?:"[^"]+"|\w+))?)`;
const CREATE_INDEX = new RegExp(
  String.raw`^create\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:(?:"[^"]+"|\w+)\s+)?on\s+(?:only\s+)?${NAME}\s*(?:using\s+\w+\s*)?\(([^)]*)\)`,
  "iu",
);
const COMMANDS = ["select", "insert", "update", "delete"] as const;
const DOLLAR_BODY = /\$([A-Za-z_]*)\$[\s\S]*?\$\1\$/gu;

/** A statement without its dollar-quoted bodies. */
function header(text: string): string {
  return text.replaceAll(DOLLAR_BODY, "$$$$");
}

function unquote(name: string): string {
  return name.replaceAll(/[\s"]/gu, "").toLowerCase();
}

function statementsOf(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles,
): readonly Statement[] {
  const out = config.rls?.out;
  const entries = [
    ...(config.doctor?.migrations ?? MIGRATION_DIRS),
    "supabase/schemas",
    ...outFiles(out),
  ];
  return [...new Set(sqlFiles(cwd, entries))].flatMap((path) => {
    const text = files.read(path);
    const generated =
      permdockSchema(cwd, { path, text }) || isBetterSupabaseModule(text);
    return sqlStatements(text).map((statement): Statement => ({
      file: rel(cwd, path),
      generated,
      ...statement,
    }));
  });
}

/**
 * The `create policy` statements of `statements`. A policy an `@bsb access` tag
 * of the project renders counts as generated, wherever its file is.
 */
async function policiesOf(
  statements: readonly Statement[],
  cwd: string,
): Promise<readonly Policy[]> {
  const tagged = await taggedPolicyIds(cwd);
  const out: Policy[] = [];
  for (const statement of statements) {
    if (!/^create\s+policy\b/iu.test(statement.text)) {
      continue;
    }
    let nodes: Awaited<ReturnType<typeof parseSqlFile>>;
    try {
      nodes = await parseSqlFile(statement.text);
    } catch (error) {
      if (error instanceof SqlSyntaxError) {
        continue;
      }
      throw error;
    }
    const policy = nodes[0] === undefined ? undefined : readPolicy(nodes[0]);
    if (policy !== undefined) {
      const table = `${policy.schema}.${policy.table}`;
      out.push({
        ...statement,
        generated:
          statement.generated || tagged.has(taggedPolicyId(table, policy.name)),
        name: policy.name,
        table,
        commands: policy.command === "all" ? COMMANDS : [policy.command],
        restrictive: !policy.permissive,
      });
    }
  }
  return out;
}

function lineOf(statement: Statement, text: string, index: number): number {
  return statement.line + text.slice(0, index).split("\n").length - 1;
}

const ROW_HELPER = /\bpermitted_\w+_row\s*\(/iu;
/**
 * A `can_<resource>(…)` call. better-supabase's own `can_subject` checks one
 * row per call by design, so a call qualified by its schema is not PermDock's.
 */
const CAN_CALL = /(?<!\bbetter_supabase"?\s*\.\s*"?)\bcan_\w+\s*\(([^)]*)\)/giu;

/** Whether a `can_<resource>(…)` call takes a column of the row it guards. */
function readsRow(args: string): boolean {
  const bare = args
    .replaceAll(/'(?:[^']|'')*'/gu, "")
    .replaceAll(/\(\s*select\s+auth\.\w+\(\)\s*\)/giu, "")
    .replaceAll(/\bauth\.\w+\(\)/giu, "")
    .replaceAll(/\b(?:null|true|false)\b/giu, "");
  return /[A-Za-z_]/u.test(bare);
}

const SET_CALL = /\bpermitted_(\w+)_rows\s*\(\s*'((?:[^']|'')*)'\s*\)/giu;
const SET_FUNCTION =
  /^create\s+(?:or\s+replace\s+)?function\s+(?:(?:"[^"]+"|\w+)\s*\.\s*)?permitted_(\w+)_rows\s*\(\s*p_permission\s+text\s*\)/iu;

/**
 * The bodies of the one-argument set helpers `permitted_<resource>_rows(p)` the
 * project defines, the last definition of each winning as a later migration
 * does.
 */
function setHelperBodies(
  statements: readonly Statement[],
): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const statement of statements) {
    const match = SET_FUNCTION.exec(header(statement.text));
    if (match !== null) {
      out.set(group(match, 1).toLowerCase(), statement.text);
    }
  }
  return out;
}

/**
 * Whether a policy reads a set helper through its fallback: the helper's body
 * has no `when '<key>'` arm for a key the policy passes, so it falls to
 * `permitted_<resource>_match`, a `security definer` function that runs once
 * per row.
 */
function callsSetPerRow(
  text: string,
  helpers: ReadonlyMap<string, string>,
): string | undefined {
  return [...text.matchAll(SET_CALL)]
    .find((call) => {
      const body = helpers.get(group(call, 1).toLowerCase());
      return (
        body !== undefined &&
        !body.includes(`when '${group(call, 2)}'`) &&
        /\bpermitted_\w+_match\s*\(/iu.test(body)
      );
    })?.[0]
    .replaceAll(/\s+/gu, " ");
}

const SET_HELPER_CALL =
  /\b(?:permitted_\w+_(?:rows|rows_for|ids_in|count|permission_keys|permission_keys_for)|permdock_role_permissions)\s*\(/giu;
const SQL_WORDS = new Set([
  "array",
  "as",
  "false",
  "from",
  "in",
  "null",
  "select",
  "true",
  "where",
]);

/** The text between the parenthesis at `open` and the one that closes it. */
function argumentsAt(text: string, open: number): string {
  let depth = 0;
  for (let at = open; at < text.length; at += 1) {
    const char = text[at];
    if (char === "(") {
      depth += 1;
    } else if (char === ")") {
      depth -= 1;
      if (depth === 0) {
        return text.slice(open + 1, at);
      }
    }
  }
  return text.slice(open + 1);
}

/**
 * Whether arguments name a column of the guarded row: a bare identifier, or one
 * qualified by the table's own name. A column of a subquery alias, such as
 * `t.id` over `unnest(…) t(id)`, is not the row.
 */
function namesRowColumn(args: string, table: string): boolean {
  const bare = args
    .replaceAll(/'(?:[^']|'')*'/gu, "")
    .replaceAll(/::\s*[\w.]+(?:\s*\[\s*\])?/gu, "")
    .replaceAll(/\b[\w.]+\s*\(/gu, "(");
  const own = table.slice(table.lastIndexOf(".") + 1);
  for (const match of bare.matchAll(
    /(?<![\w."])("?[A-Za-z_][\w$]*"?)(?:\s*\.\s*("?[A-Za-z_][\w$]*"?))?/gu,
  )) {
    const head = unquote(group(match, 1));
    if (match[2] === undefined) {
      if (!SQL_WORDS.has(head)) {
        return true;
      }
    } else if (head === own) {
      return true;
    }
  }
  return false;
}

/**
 * The first set helper a policy calls with a column of its own row, such as
 * better-supabase's `permitted_<resource>_rows('key', array[id])`: Postgres
 * runs a correlated subquery again for every row.
 */
function correlatedSetCall(text: string, table: string): string | undefined {
  for (const call of text.matchAll(SET_HELPER_CALL)) {
    const open = call.index + call[0].length - 1;
    const args = argumentsAt(text, open);
    if (namesRowColumn(args, table)) {
      return `${call[0]}${args})`.replaceAll(/\s+/gu, " ");
    }
  }
  return undefined;
}

/**
 * PD103: a policy calls a PermDock helper once per row: the row form
 * `permitted_<resource>_row(row, …)`, `can_<resource>(…)` on a column of the
 * row, a set helper such as `permitted_<resource>_rows('key', array[id])`
 * passed a column of the row, which makes it a correlated subquery, or a set
 * helper `permitted_<resource>_rows('key')` whose body has no arm for the key
 * and so calls `permitted_<resource>_match` for every row. The helpers are
 * `security definer`, so the planner cannot inline them and a table scan makes
 * one call per row.
 */
export async function pd103(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): Promise<readonly DoctorFinding[]> {
  const statements = statementsOf(cwd, config, files);
  const helpers = setHelperBodies(statements);
  return (await policiesOf(statements, cwd)).flatMap(
    (policy): DoctorFinding[] => {
      const text = header(policy.text);
      const setCall = callsSetPerRow(text, helpers);
      const correlated = correlatedSetCall(text, policy.table);
      const perRow =
        ROW_HELPER.test(text) ||
        [...text.matchAll(CAN_CALL)].some((call) => readsRow(group(call, 1))) ||
        setCall !== undefined ||
        correlated !== undefined;
      const correlatedDetail =
        correlated === undefined
          ? ""
          : `: ${correlated} takes a column of the row, so the set is read again for every row`;
      const detail =
        setCall === undefined
          ? correlatedDetail
          : `: ${setCall} has no arm for its key and calls permitted_*_match for every row`;
      return perRow
        ? [
            {
              code: "PD103",
              severity: "warning",
              target: `${policy.file}:${policy.table}:${policy.name}`,
              message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.table} calls a PermDock helper once per row${detail}`,
              fix: "lead with the tenant: <tenant column> = any(array(select permdock.permitted_<scope>_ids('<key>'))); run permdock generate --only rls for a generated policy, which writes a set helper that states each key's arm",
            },
          ]
        : [];
    },
  );
}

/**
 * PD104: two permissive policies cover one command of a table and the app wrote
 * one of them. Postgres evaluates every permissive policy and ORs the results,
 * so each added policy adds a predicate to every scan.
 */
export async function pd104(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): Promise<readonly DoctorFinding[]> {
  const groups = new Map<string, Policy[]>();
  for (const policy of await policiesOf(
    statementsOf(cwd, config, files),
    cwd,
  )) {
    if (policy.restrictive) {
      continue;
    }
    for (const command of policy.commands) {
      const key = `${policy.table}:${command}`;
      groups.set(key, [...(groups.get(key) ?? []), policy]);
    }
  }
  const findings: DoctorFinding[] = [];
  for (const [key, policies] of groups) {
    const names = [...new Set(policies.map((policy) => policy.name))];
    if (names.length < 2 || policies.every((policy) => policy.generated)) {
      continue;
    }
    findings.push({
      code: "PD104",
      severity: "warning",
      target: key,
      message: `${key.replace(":", " ")} has ${String(names.length)} permissive policies (${names.join(", ")}), and Postgres evaluates all of them`,
      fix: "merge the app policy into the generated predicate, or make it restrictive",
    });
  }
  return findings;
}

function indexedColumns(
  statements: readonly Statement[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const leads = new Map<string, Set<string>>();
  for (const statement of statements) {
    const match = CREATE_INDEX.exec(header(statement.text));
    if (match === null) {
      continue;
    }
    const first = group(match, 2).split(",")[0]?.trim() ?? "";
    const column = unquote(first.split(/\s+/u)[0] ?? "");
    const table = tableKey(group(match, 1).replaceAll(/\s/gu, ""));
    leads.set(table, (leads.get(table) ?? new Set<string>()).add(column));
  }
  return leads;
}

type Wanted = {
  readonly table: string;
  readonly column: string;
  readonly role: string;
};

export function tableOf(resource: string, entry: RlsTable): string | undefined {
  if (entry === false || typeof entry === "string") {
    return entry === false ? undefined : tableKey(entry);
  }
  if ("tableOf" in entry) {
    return undefined;
  }
  return tableKey(entry.table ?? resource);
}

function wantedIndexes(config: PermDockConfig): readonly Wanted[] {
  const wanted: Wanted[] = [];
  for (const [resource, entry] of Object.entries(config.rls?.tables ?? {})) {
    const table = tableOf(resource, entry);
    if (table === undefined || typeof entry !== "object") {
      continue;
    }
    if ("tableOf" in entry) {
      continue;
    }
    for (const [child, column] of Object.entries(entry.follows ?? {})) {
      wanted.push({
        table: tableKey(child),
        column,
        role: `follows ${resource}`,
      });
    }
    if (entry.walk !== undefined && entry.user !== undefined) {
      wanted.push({ table, column: entry.user, role: "walk user" });
    }
    if (entry.via !== undefined) {
      const hops = viaList(entry.via);
      const [head] = hops;
      if (head?.key !== undefined) {
        wanted.push({ table, column: head.key, role: "parent key" });
      }
      for (const [index, hop] of hops.entries()) {
        wanted.push({
          table: tableKey(hop.table),
          column: hop.column,
          role:
            index === hops.length - 1
              ? "parent scope column"
              : `hop ${index + 1} column`,
        });
      }
    }
  }
  return wanted;
}

/**
 * PD105: a `follows` foreign key, a `via` parent column or a `walk` user column
 * leads no index in the schema or migrations. The generated policies and
 * helpers filter and join on it, so each lookup scans the table.
 */
export function pd105(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly DoctorFinding[] {
  const wanted = wantedIndexes(config);
  if (wanted.length === 0) {
    return [];
  }
  const leads = indexedColumns(statementsOf(cwd, config, files));
  return wanted.flatMap((item): DoctorFinding[] => {
    if (leads.get(item.table)?.has(unquote(item.column)) === true) {
      return [];
    }
    return [
      {
        code: "PD105",
        severity: "warning",
        target: `${item.table}.${item.column}`,
        message: `${item.table}.${item.column} (${item.role}) leads no index, so the policies that read it scan the table`,
        fix: `create index on ${item.table} (${item.column}); permdock generate --only rls writes it into indexes.sql`,
      },
    ];
  });
}

const KEY_TEXT = String.raw`[\w."]*id"?\s*::\s*text\b`;
/**
 * A key column cast to text on either side of a comparison: `=`, `<>`, `in
 * (...)`, `= any (...)`. A cast in a select list, a `jsonb` key or an `into`
 * reads the value and leaves the index alone.
 */
const TEXT_CAST = new RegExp(
  String.raw`(?:^|[^\w"])(?:${KEY_TEXT}\s*(?:=|<>|!=|\bin\s*\(|\bis\s+(?:not\s+)?distinct\s+from\b)|(?:=|<>|!=|\bin\s*\(\s*(?!select\b)|\bis\s+(?:not\s+)?distinct\s+from)\s*${KEY_TEXT})`,
  "giu",
);

/**
 * A `create function` in the PermDock helper schema: PermDock's own helper,
 * also when `supabase db schema declarative sync` copies it into a migration
 * without the generated header. Its text casts compare a token claim or an
 * argument with a row the user column already narrowed, on purpose.
 */
function helperFunction(schema: string): RegExp {
  const name = schema.replaceAll(/[.*+?^${}()|[\]\\]/gu, String.raw`\$&`);
  return new RegExp(
    String.raw`^create\s+(?:or\s+replace\s+)?function\s+"?${name}"?\s*\.`,
    "iu",
  );
}

/**
 * PD106: a statement of the app's casts a key column to `text`, as in `id::text
 * = any(…)`. The cast hides the column from its index, so the statement scans
 * the table. Cast the other side to the column's type.
 */
export function pd106(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly DoctorFinding[] {
  const helper = helperFunction(
    config.rls?.schema ?? config.rls?.rbac?.schema ?? PERMDOCK_SCHEMA,
  );
  return statementsOf(cwd, config, files)
    .filter((statement) => !statement.generated && !helper.test(statement.text))
    .flatMap((statement): DoctorFinding[] => {
      const first = [...statement.text.matchAll(TEXT_CAST)][0];
      if (first === undefined) {
        return [];
      }
      const line = lineOf(statement, statement.text, first.index);
      return [
        {
          code: "PD106",
          severity: "warning",
          target: `${statement.file}:${String(line)}`,
          message: `${statement.file}:${String(line)} casts a key column to text, which the column's index cannot serve`,
          fix: "cast the other side to the column type: id = any(ids::uuid[]) instead of id::text = any(ids)",
        },
      ];
    });
}

const CUSTOM_ROLE_TABLE = /\bcustom_role_(?:permissions|includes)\b/iu;
const UNSARGABLE_TENANT =
  /\btenant_id"?\s*::\s*text\b|\btenant_id"?\s+is\s+not\s+distinct\s+from\b/iu;

const CREATE_FUNCTION = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?function\s+${NAME}\s*\(`,
  "iu",
);

function functionName(statement: Statement): string | undefined {
  const match = CREATE_FUNCTION.exec(statement.text);
  return match === null ? undefined : unquote(group(match, 1));
}

/**
 * PD107: a statement reads a custom-role table and compares `tenant_id` through
 * a `text` cast or `is not distinct from`. Neither form can use the table's
 * `(tenant_id, …)` index, so each probe scans every tenant's roles. A function
 * that a later migration or the schema files define again is not reported: the
 * database runs the last definition.
 */
export function pd107(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly DoctorFinding[] {
  const statements = statementsOf(cwd, config, files);
  const last = new Map<string, number>();
  for (const [index, statement] of statements.entries()) {
    const name = functionName(statement);
    if (name !== undefined) {
      last.set(name, index);
    }
  }
  return statements.flatMap((statement, index) => {
    const name = functionName(statement);
    if (
      !CUSTOM_ROLE_TABLE.test(statement.text) ||
      (name !== undefined && last.get(name) !== index)
    ) {
      return [];
    }
    const match = UNSARGABLE_TENANT.exec(statement.text);
    if (match === null) {
      return [];
    }
    return [
      {
        code: "PD107",
        severity: "warning" as const,
        target: `${statement.file}:${String(statement.line)}`,
        message: `${statement.file}:${String(statement.line)} probes a custom-role table with ${match[0].trim()}, which cannot use the tenant index`,
        fix: "compare tenant_id = $tenant::uuid with explicit null branches; permdock generate --only rls writes that form",
      },
    ];
  });
}

const ROWS_CALL = /\bpermitted_\w+_rows\s*\(\s*([^()]*?)\s*\)/giu;
const TENANT_LEAD =
  /\bpermitted_\w+_id_array\s*\(|\bpermitted_\w+_ids_by_permission\s*\(|\bpermdock_tenant_has\s*\(|=\s*any\s*\(\s*array\s*\(\s*select\s+[\w."]*\bpermitted_\w+_ids\s*\(/iu;

/**
 * PD108: an app policy calls `permitted_<resource>_rows(p)` with no tenant
 * argument and no tenant-led predicate beside it. The set covers every tenant
 * the caller can read, so a query for one tenant still scans all of them. A
 * generated policy reads the one-argument form only where no tenant can lead
 * it, so it is not reported.
 */
export async function pd108(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): Promise<readonly DoctorFinding[]> {
  return (await policiesOf(statementsOf(cwd, config, files), cwd)).flatMap(
    (policy): DoctorFinding[] => {
      if (policy.generated) {
        return [];
      }
      const text = header(policy.text);
      const alone = [...text.matchAll(ROWS_CALL)].some(
        (call) => !group(call, 1).includes(","),
      );
      if (!alone || TENANT_LEAD.test(text)) {
        return [];
      }
      return [
        {
          code: "PD108",
          severity: "warning",
          target: `${policy.file}:${policy.table}:${policy.name}`,
          message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.table} reads permitted_*_rows without a tenant, so it covers every tenant the caller can read`,
          fix: "lead with <tenant column> = any(array(select permdock.permitted_<scope>_ids_by_permission(p))); a tenant argument read from the row, permitted_<resource>_rows(p, <tenant column>), runs once per row (PD103)",
        },
      ];
    },
  );
}

const QNAME = String.raw`("[^"]+"|[A-Za-z_]\w*)\s*\.\s*("[^"]+"|[A-Za-z_]\w*)`;
const CREATE_RELATION = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?(?:(materialized\s+)?view|(?:unlogged\s+)?table)\s+(?:if\s+not\s+exists\s+)?${QNAME}`,
  "iu",
);
const MEMO_TRIGGER = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?trigger\s+"?permdock_memo_generation"?\s[\s\S]*?\bon\s+${QNAME}`,
  "iu",
);
const MEMO_FUNCTION = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?function\s+${QNAME}\s*\(`,
  "iu",
);
const QUALIFIED = new RegExp(String.raw`${QNAME}(\s*\()?`, "gu");
const AUTH_READ =
  /\b(?:from|join)\s+(?:"auth"|auth)\s*\.\s*("[^"]+"|\w+)(?!\s*\()/giu;
const TRACED_SCHEMAS = new Set(["pg_catalog", "auth", "better_supabase"]);

/**
 * PD139: a memoized PermDock helper reads a relation the memo generation
 * triggers cannot see. The memo lasts for the statement and only a statement
 * trigger on a table the body reads ends it early, so a write to a table read
 * through a view, a function outside the helper schema, or `auth.*`, or to a
 * table without the trigger, leaves the answer stale until the statement ends.
 */
export function pd139(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): Promise<readonly DoctorFinding[]> {
  const statements = statementsOf(cwd, config, files);
  const helperSchema = (config.rls?.schema ?? "permdock").toLowerCase();
  const relations = new Map<string, "table" | "view">();
  const triggered = new Set<string>();
  const memoized = new Map<string, Statement>();
  for (const statement of statements) {
    const text = statement.text.trimStart();
    const relation = CREATE_RELATION.exec(text);
    if (relation !== null) {
      const key = `${unquote(group(relation, 2))}.${unquote(group(relation, 3))}`;
      relations.set(
        key,
        /\bview\b/iu.test(text.slice(0, relation[0].length)) ? "view" : "table",
      );
      continue;
    }
    const trigger = MEMO_TRIGGER.exec(text);
    if (trigger !== null) {
      triggered.add(
        `${unquote(group(trigger, 1))}.${unquote(group(trigger, 2))}`,
      );
      continue;
    }
    const fn = MEMO_FUNCTION.exec(text);
    if (
      fn !== null &&
      text.includes("permdock.m.") &&
      text.includes("v_disc")
    ) {
      memoized.set(
        `${unquote(group(fn, 1))}.${unquote(group(fn, 2))}`,
        statement,
      );
    }
  }
  const findings: DoctorFinding[] = [];
  for (const [name, statement] of memoized) {
    const body = statement.text.slice(statement.text.indexOf("$$"));
    const reasons = new Map<string, string>();
    for (const match of body.matchAll(QUALIFIED)) {
      const schema = unquote(group(match, 1));
      const key = `${schema}.${unquote(group(match, 2))}`;
      if (match[3] !== undefined) {
        if (schema !== helperSchema && !TRACED_SCHEMAS.has(schema)) {
          reasons.set(key, `calls ${key}(), whose reads no trigger watches`);
        }
        continue;
      }
      const kind = relations.get(key);
      if (kind === "view") {
        reasons.set(
          key,
          `reads the view ${key}, whose tables no trigger watches`,
        );
      } else if (kind === "table" && !triggered.has(key)) {
        reasons.set(
          key,
          `reads ${key}, which has no permdock_memo_generation trigger`,
        );
      }
    }
    for (const match of body.matchAll(AUTH_READ)) {
      const key = `auth.${unquote(group(match, 1))}`;
      reasons.set(key, `reads ${key}, which the memo triggers skip`);
    }
    for (const [read, reason] of reasons) {
      findings.push({
        code: "PD139",
        severity: "warning",
        target: `${statement.file}:${name}:${read}`,
        message: `${statement.file}:${String(statement.line)} ${name} keeps its answer for the statement but ${reason}: a write to it earlier in the same statement is not seen until the next one`,
        fix: "read the table directly in the membership source or condition so permdock generate adds the trigger, add a permdock_memo_generation statement trigger on the tables behind it, or set rls.memo: 'none'",
      });
    }
  }
  return Promise.resolve(findings);
}
