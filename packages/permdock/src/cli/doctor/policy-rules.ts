import type { DoctorFiles, DoctorFinding } from "../shared/doctor-types.ts";
import type { SqlNode, SqlPolicy } from "../sql/ast.ts";
import type { TenantPredicate } from "../sql/tenant-predicates.ts";
import type { PermDockConfig } from "../types.ts";

import { isRecord } from "../../core/compact.ts";
import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import { outFiles } from "../core/output-files.ts";
import { rel, sqlFiles } from "../files.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { nodeFiles } from "../shared/doctor-files.ts";
import {
  SqlSyntaxError,
  charIndex,
  parseSqlFile,
  readPolicy,
  readRelation,
} from "../sql/ast.ts";
import { isBetterSupabaseModule } from "../sql/bsb-module.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { group, sqlStatements } from "../sql/statements.ts";
import { tenantPredicates } from "../sql/tenant-predicates.ts";
import { permdockSchema } from "./schema-checks.ts";

/** One SQL file the policy rules read. */
export type PolicySource = {
  readonly file: string;
  readonly text: string;
  /** Written by `permdock generate` or a better-supabase block. */
  readonly generated: boolean;
};

/** The codes `policyRuleFindings` reports, in the order of the doctor table. */
export const POLICY_RULE_CODES = [
  "PD146",
  "PD147",
  "PD148",
  "PD149",
  "PD150",
  "PD151",
] as const;
export type PolicyRuleCode = (typeof POLICY_RULE_CODES)[number];

/** A `create policy` statement with where it sits. */
type FoundPolicy = SqlPolicy & {
  readonly file: string;
  readonly line: number;
  readonly generated: boolean;
  /** `schema.table`, lower case. */
  readonly key: string;
  readonly predicates: readonly TenantPredicate[];
  /** Every relation the clauses read, as `schema.table`. */
  readonly reads: readonly string[];
};

const NAME = String.raw`((?:"[^"]+"|\w+)(?:\s*\.\s*(?:"[^"]+"|\w+))?)`;
const IDENT = String.raw`("[^"]+"|\w+)`;
const CREATE_INDEX = new RegExp(
  String.raw`^create\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:(?:"[^"]+"|\w+)\s+)?on\s+(?:only\s+)?${NAME}\s*(?:using\s+\w+\s*)?\(\s*("[^"]+"|\w+)`,
  "iu",
);
const CREATE_TABLE = new RegExp(
  String.raw`^create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${NAME}`,
  "iu",
);
const ALTER_TABLE = new RegExp(
  String.raw`^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}`,
  "iu",
);
const KEY_LIST = /\b(?:primary\s+key|unique)\s*\(\s*("[^"]+"|\w+)/giu;
const COLUMN_KEY =
  /(?:^|,|\()\s*("[^"]+"|\w+)\s+[^,()]*?(?:\([^()]*\)[^,()]*?)?\b(?:primary\s+key|unique)\b/giu;
const DROP_POLICY = new RegExp(
  String.raw`^drop\s+policy\s+(?:if\s+exists\s+)?${IDENT}\s+on\s+${NAME}`,
  "iu",
);
const RENAME_POLICY = new RegExp(
  String.raw`^alter\s+policy\s+${IDENT}\s+on\s+${NAME}\s+rename\s+to\s+${IDENT}`,
  "iu",
);
const DROP_TABLE = new RegExp(
  String.raw`^drop\s+table\s+(?:if\s+exists\s+)?${NAME}`,
  "iu",
);

function unquote(name: string): string {
  return name.replaceAll(/[\s"]/gu, "").toLowerCase();
}

function unquoteIdent(name: string): string {
  return name.startsWith('"') ? name.slice(1, -1) : name.toLowerCase();
}

/**
 * The SQL files of a project the doctor reads for policies: the migration
 * folders, `supabase/schemas` and the generated `rls.out` files.
 */
export function projectPolicySources(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly PolicySource[] {
  const entries = [
    ...(config.doctor?.migrations ?? MIGRATION_DIRS),
    "supabase/schemas",
    ...outFiles(config.rls?.out),
  ];
  return pathSources(cwd, entries, files);
}

/** The SQL files under `entries`, each marked generated or written by hand. */
export function pathSources(
  cwd: string,
  entries: readonly string[],
  files: DoctorFiles = nodeFiles,
): readonly PolicySource[] {
  return [...new Set(sqlFiles(cwd, entries))].map((path) => {
    const text = files.read(path);
    return {
      file: rel(cwd, path),
      text,
      generated:
        permdockSchema(cwd, { path, text }) || isBetterSupabaseModule(text),
    };
  });
}

/** Every relation a clause reads in a `from` or `join`. */
function relationsRead(expr: unknown): readonly string[] {
  const out: string[] = [];
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [kind, node] of Object.entries(value)) {
      if (kind === "RangeVar") {
        const relation = readRelation(node);
        if (relation !== undefined) {
          out.push(`${relation.schema ?? "?"}.${relation.name}`.toLowerCase());
        }
        continue;
      }
      visit(node);
    }
  };
  visit(expr);
  return out;
}

function lineAt(statement: SqlNode, base: number, byte: number): number {
  if (byte < 0) {
    return base;
  }
  const index = charIndex(statement.text)(byte);
  return base + statement.text.slice(0, index).split("\n").length - 1;
}

type Scan = {
  readonly policies: readonly FoundPolicy[];
  /** The first column of each index, primary key and unique key, per table. */
  readonly leads: ReadonlyMap<string, ReadonlySet<string>>;
  readonly duplicates: readonly DoctorFinding[];
};

function addLead(
  leads: Map<string, Set<string>>,
  table: string,
  column: string,
): void {
  const key = tableKey(table.replaceAll(/\s/gu, ""));
  let set = leads.get(key);
  if (set === undefined) {
    set = new Set();
    leads.set(key, set);
  }
  set.add(unquote(column));
}

function keyLeads(text: string, leads: Map<string, Set<string>>): void {
  const index = CREATE_INDEX.exec(text);
  if (index !== null) {
    addLead(leads, group(index, 1), group(index, 2));
    return;
  }
  const table = CREATE_TABLE.exec(text) ?? ALTER_TABLE.exec(text);
  if (table === null) {
    return;
  }
  const name = group(table, 1);
  for (const match of text.matchAll(KEY_LIST)) {
    addLead(leads, name, group(match, 1));
  }
  if (CREATE_TABLE.test(text)) {
    const body = text.slice(text.indexOf("("));
    for (const match of body.matchAll(COLUMN_KEY)) {
      const column = group(match, 1);
      if (!/^(?:primary|unique|constraint|check|foreign)$/iu.test(column)) {
        addLead(leads, name, column);
      }
    }
  }
}

/**
 * The first column of each index, primary key and unique key `sqls` create, per
 * `schema.table`, generated indexes included.
 */
export function indexLeads(
  sqls: readonly string[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const leads = new Map<string, Set<string>>();
  for (const sql of sqls) {
    for (const statement of sqlStatements(sql)) {
      keyLeads(statement.text.trimStart(), leads);
    }
  }
  return leads;
}

/**
 * One stream of statements applied in order: the declarative schema files, the
 * migrations, or the generated output. Each keeps its own policy names.
 */
function streamOf(source: PolicySource): string {
  if (source.generated) {
    return `generated:${source.file}`;
  }
  return source.file.includes("supabase/schemas/") ? "schemas" : "migrations";
}

/**
 * Forgets the policy names of a dropped table; deleting while iterating a Map
 * is safe.
 */
function forgetTable(names: Map<string, unknown>, table: string): void {
  for (const key of names.keys()) {
    if (key.startsWith(`${table}:`)) {
      names.delete(key);
    }
  }
}

async function scan(
  sources: readonly PolicySource[],
  schema: string,
): Promise<Scan> {
  const policies: FoundPolicy[] = [];
  const leads = new Map<string, Set<string>>();
  const duplicates: DoctorFinding[] = [];
  const named = new Map<string, Map<string, string>>();
  for (const source of sources) {
    const stream = streamOf(source);
    let names = named.get(stream);
    if (names === undefined) {
      names = new Map();
      named.set(stream, names);
    }
    for (const statement of sqlStatements(source.text)) {
      const text = statement.text.trimStart();
      keyLeads(text, leads);
      const drop = DROP_POLICY.exec(text);
      if (drop !== null) {
        names.delete(
          `${tableKey(unquote(group(drop, 2)))}:${unquoteIdent(group(drop, 1))}`,
        );
        continue;
      }
      const rename = RENAME_POLICY.exec(text);
      if (rename !== null) {
        const table = tableKey(unquote(group(rename, 2)));
        const from = `${table}:${unquoteIdent(group(rename, 1))}`;
        const at = names.get(from);
        names.delete(from);
        if (at !== undefined) {
          names.set(`${table}:${unquoteIdent(group(rename, 3))}`, at);
        }
        continue;
      }
      const dropTable = DROP_TABLE.exec(text);
      if (dropTable !== null) {
        forgetTable(names, tableKey(unquote(group(dropTable, 1))));
        continue;
      }
      if (!/^create\s+policy\b/iu.test(text)) {
        continue;
      }
      let nodes: readonly SqlNode[];
      try {
        nodes = await parseSqlFile(text);
      } catch (error) {
        if (error instanceof SqlSyntaxError) {
          continue;
        }
        throw error;
      }
      const node = nodes[0];
      const policy = node === undefined ? undefined : readPolicy(node);
      if (node === undefined || policy === undefined) {
        continue;
      }
      const leading = statement.text.length - text.length;
      const line =
        statement.line +
        statement.text.slice(0, leading).split("\n").length -
        1;
      const key = `${policy.schema}.${policy.table}`.toLowerCase();
      const where = `${source.file}:${String(line)}`;
      const nameKey = `${key}:${policy.name}`;
      const earlier = names.get(nameKey);
      if (earlier !== undefined) {
        duplicates.push({
          code: "PD150",
          severity: "error",
          target: `${source.file}:${key}:${policy.name}`,
          message: `${where} creates policy ${policy.name} on ${key}, which ${earlier} already created, so the migration fails with policy already exists`,
          fix: `give the policy its own name, or drop policy if exists ${policy.name} on ${key} before it`,
        });
      }
      names.set(nameKey, where);
      const predicates = [
        ...tenantPredicates(policy.using, schema),
        ...tenantPredicates(policy.check, schema),
      ].map((item) => ({
        ...item,
        location: item.location < 0 ? -1 : lineAt(node, line, item.location),
      }));
      policies.push({
        ...policy,
        file: source.file,
        line,
        generated: source.generated,
        key,
        predicates,
        reads: [...relationsRead(policy.using), ...relationsRead(policy.check)],
      });
    }
  }
  return { policies, leads, duplicates };
}

function shapeFindings(policy: FoundPolicy, scanned: Scan): DoctorFinding[] {
  if (policy.generated) {
    return [];
  }
  const slow = policy.predicates.filter((item) => item.form === "subquery");
  return slow.map((item) => {
    const indexed =
      scanned.leads.get(policy.key)?.has(item.column.toLowerCase()) === true;
    return {
      code: "PD146",
      severity: "warning",
      target: `${policy.file}:${policy.key}:${policy.name}:${item.column}`,
      message: `${policy.file}:${String(item.location < 0 ? policy.line : item.location)} policy ${policy.name} on ${policy.key} tests ${item.column} in (select ${item.helper}(...)), which Postgres plans as a hashed SubPlan filter, so a read without its own ${item.column} filter scans the table`,
      fix: indexed
        ? `write ${item.column} = any(array(select ${item.helper}(...))): the helper runs once and the index on ${item.column} serves the array; permdock rls migrate --rewrite-shape rewrites every such policy`
        : `create index on ${policy.key} (${item.column}), then write ${item.column} = any(array(select ${item.helper}(...))); permdock rls migrate --rewrite-shape rewrites the policy once the index exists`,
    };
  });
}

function indexFindings(policy: FoundPolicy, scanned: Scan): DoctorFinding[] {
  if (policy.generated) {
    return [];
  }
  const columns = [...new Set(policy.predicates.map((item) => item.column))];
  return columns
    .filter(
      (column) =>
        scanned.leads.get(policy.key)?.has(column.toLowerCase()) !== true,
    )
    .map((column) => ({
      code: "PD147",
      severity: "warning" as const,
      target: `${policy.key}.${column}`,
      message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.key} tests ${column} against a PermDock helper, and no index leads with ${column}, so Postgres filters every row`,
      fix: `create index on ${policy.key} (${column}); permdock generate --helpers-only writes it into the indexes part`,
    }));
}

/** The clauses Postgres accepts for each command, and the one a grant needs. */
function clauseFindings(policy: FoundPolicy): DoctorFinding[] {
  const where = `${policy.file}:${String(policy.line)}`;
  const target = `${policy.file}:${policy.key}:${policy.name}`;
  const out: DoctorFinding[] = [];
  if (policy.command === "insert" && policy.using !== undefined) {
    out.push({
      code: "PD148",
      severity: "error",
      target,
      message: `${where} insert policy ${policy.name} on ${policy.key} has using, which Postgres rejects: only with check applies to insert`,
      fix: "move the condition into with check (...)",
    });
  }
  if (
    (policy.command === "select" || policy.command === "delete") &&
    policy.check !== undefined
  ) {
    out.push({
      code: "PD148",
      severity: "error",
      target,
      message: `${where} ${policy.command} policy ${policy.name} on ${policy.key} has with check, which Postgres rejects for ${policy.command}`,
      fix: "move the condition into using (...)",
    });
  }
  const noUsing = policy.using === undefined;
  const noCheck = policy.check === undefined;
  const needed = ((): boolean => {
    switch (policy.command) {
      case "insert":
        return noCheck;
      case "select":
      case "delete":
        return noUsing;
      case "update":
        return policy.permissive ? noUsing : noUsing && noCheck;
      case "all":
        return noUsing && noCheck;
      default: {
        const unhandled: never = policy.command;
        return unhandled;
      }
    }
  })();
  if (needed && out.length === 0) {
    const clause = policy.command === "insert" ? "with check" : "using";
    out.push({
      code: "PD149",
      severity: "warning",
      target,
      message: policy.permissive
        ? `${where} permissive ${policy.command} policy ${policy.name} on ${policy.key} has no ${clause}, so it grants nothing`
        : `${where} restrictive ${policy.command} policy ${policy.name} on ${policy.key} has no ${clause}, so it restricts nothing`,
      fix: `state the condition in ${clause} (...); write ${clause} (true) when every row is meant`,
    });
  }
  return out;
}

function selfReadFindings(policy: FoundPolicy): DoctorFinding[] {
  const own = policy.key;
  const bare = `?.${policy.table.toLowerCase()}`;
  const reads = policy.reads.some(
    (read) => read === own || (read === bare && policy.schema === "public"),
  );
  return reads
    ? [
        {
          code: "PD151",
          severity: "error",
          target: `${policy.file}:${policy.key}:${policy.name}`,
          message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.key} reads ${policy.key} itself, so every query on it fails with 42P17 infinite recursion detected in policy`,
          fix: `read ${policy.key} inside a security definer function, such as the member_<scope>_ids() helper permdock generate writes, and call it from the policy`,
        },
      ]
    : [];
}

/**
 * PD146 to PD151 over `sources`: the policy shape, the index under a tenant
 * predicate, the clauses of each command, a policy that grants nothing,
 * duplicate names and a policy that reads its own table.
 */
export async function policyRuleFindings(
  sources: readonly PolicySource[],
  schema: string = PERMDOCK_SCHEMA,
): Promise<readonly DoctorFinding[]> {
  const scanned = await scan(sources, schema);
  const byCode = new Map<string, DoctorFinding[]>(
    POLICY_RULE_CODES.map((code) => [code, []]),
  );
  for (const policy of scanned.policies) {
    for (const finding of [
      ...shapeFindings(policy, scanned),
      ...indexFindings(policy, scanned),
      ...clauseFindings(policy),
      ...selfReadFindings(policy),
    ]) {
      byCode.get(finding.code)?.push(finding);
    }
  }
  byCode.get("PD150")?.push(...scanned.duplicates);
  const indexed = byCode.get("PD147") ?? [];
  byCode.set(
    "PD147",
    indexed.filter(
      (finding, at) =>
        indexed.findIndex((item) => item.target === finding.target) === at,
    ),
  );
  return POLICY_RULE_CODES.flatMap((code) => byCode.get(code) ?? []);
}

const cache = new WeakMap<
  DoctorFiles,
  Map<string, Promise<readonly DoctorFinding[]>>
>();

/**
 * `policyRuleFindings` over the project's SQL, read once per doctor run and
 * shared by the six checks.
 */
function projectPolicyFindings(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles,
): Promise<readonly DoctorFinding[]> {
  let byCwd = cache.get(files);
  if (byCwd === undefined) {
    byCwd = new Map();
    cache.set(files, byCwd);
  }
  const schema = config.rls?.schema ?? PERMDOCK_SCHEMA;
  const key = `${cwd}\0${schema}`;
  let found = byCwd.get(key);
  if (found === undefined) {
    found = policyRuleFindings(
      projectPolicySources(cwd, config, files),
      schema,
    );
    byCwd.set(key, found);
  }
  return found;
}

/** One check of `POLICY_RULE_CODES` for the doctor table. */
export async function policyRule(
  code: PolicyRuleCode,
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): Promise<readonly DoctorFinding[]> {
  return (await projectPolicyFindings(cwd, config, files)).filter(
    (finding) => finding.code === code,
  );
}

const IDS_CALL = /\b(?:permitted|member)_\w+_id(?:s|_array)\b/iu;

/**
 * An index for each column a hand-written policy tests against a PermDock ids
 * helper, in either form. `permdock generate --helpers-only` writes them into
 * the indexes part, less the ones an index already leads with.
 */
export async function tenantIndexTargets(
  sources: readonly PolicySource[],
  schema: string = PERMDOCK_SCHEMA,
): Promise<
  readonly { readonly table: string; readonly columns: readonly string[] }[]
> {
  const out = new Map<string, { table: string; columns: string[] }>();
  for (const source of sources) {
    if (source.generated || !IDS_CALL.test(source.text)) {
      continue;
    }
    for (const statement of sqlStatements(source.text)) {
      const text = statement.text.trimStart();
      if (!/^create\s+policy\b/iu.test(text) || !IDS_CALL.test(text)) {
        continue;
      }
      let nodes: readonly SqlNode[];
      try {
        nodes = await parseSqlFile(text);
      } catch (error) {
        if (error instanceof SqlSyntaxError) {
          continue;
        }
        throw error;
      }
      const policy = nodes[0] === undefined ? undefined : readPolicy(nodes[0]);
      if (policy === undefined) {
        continue;
      }
      const table = `${policy.schema}.${policy.table}`;
      for (const item of [
        ...tenantPredicates(policy.using, schema),
        ...tenantPredicates(policy.check, schema),
      ]) {
        out.set(`${table}\0${item.column}`, { table, columns: [item.column] });
      }
    }
  }
  return [...out.values()];
}
