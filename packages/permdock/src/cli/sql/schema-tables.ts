import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import type { Policy } from "../../index.ts";
import type { PermDockConfig, RlsTable } from "../types.ts";
import type { SqlNode } from "./ast.ts";
import type { SqlFactsReader } from "./memo.ts";

import { isRecord } from "../../core/compact.ts";
import { scopeList } from "../../core/scopes.ts";
import { supabaseDir } from "../supabase-dir.ts";
import { SqlSyntaxError, parseSqlFile } from "./ast.ts";
import { sqlFacts } from "./memo.ts";

/** Each table the schema files create, as `schema.table`, with its column types. */
export type SchemaTables = ReadonlyMap<string, ReadonlyMap<string, string>>;

function sqlFiles(dir: string): readonly string[] {
  let entries: readonly string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return [];
  }
  return entries.toSorted().flatMap((entry) => {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      return entry === "permdock" ? [] : sqlFiles(path);
    }
    return entry.endsWith(".sql") ? [path] : [];
  });
}

function svals(list: unknown): readonly string[] {
  return Array.isArray(list)
    ? list.flatMap((item: unknown) =>
        isRecord(item) &&
        isRecord(item["String"]) &&
        typeof item["String"]["sval"] === "string"
          ? [item["String"]["sval"]]
          : [],
      )
    : [];
}

function columnTypes(elements: unknown): Map<string, string> {
  const columns = new Map<string, string>();
  for (const element of Array.isArray(elements) ? elements : []) {
    const column: unknown = isRecord(element)
      ? element["ColumnDef"]
      : undefined;
    if (isRecord(column) && typeof column["colname"] === "string") {
      const type = isRecord(column["typeName"])
        ? svals(column["typeName"]["names"]).filter(
            (part) => part !== "pg_catalog",
          )
        : [];
      columns.set(column["colname"], type.join("."));
    }
  }
  return columns;
}

/**
 * The table statements of one file, in order: `create` with its columns, and
 * the `add`, `drop` and `rename` column changes of `alter table` (a rename as
 * old and new name).
 */
type TableOp = "create" | "add" | "drop" | "rename";
type FileTables = readonly (readonly [
  TableOp,
  string,
  readonly (readonly [string, string])[],
])[];

const TABLE_OPS: ReadonlySet<unknown> = new Set([
  "create",
  "add",
  "drop",
  "rename",
]);

function isFileTables(value: unknown): value is FileTables {
  return (
    Array.isArray(value) &&
    value.every(
      (entry: unknown) =>
        Array.isArray(entry) &&
        TABLE_OPS.has(entry[0]) &&
        typeof entry[1] === "string" &&
        Array.isArray(entry[2]) &&
        entry[2].every(
          (column: unknown) =>
            Array.isArray(column) &&
            typeof column[0] === "string" &&
            typeof column[1] === "string",
        ),
    )
  );
}

function relationName(relation: unknown): string | undefined {
  if (!isRecord(relation) || typeof relation["relname"] !== "string") {
    return undefined;
  }
  const schema =
    typeof relation["schemaname"] === "string"
      ? relation["schemaname"]
      : "public";
  return `${schema}.${relation["relname"]}`;
}

/** The column changes of one `alter table`, grouped by kind in order. */
function alterOps(table: string, cmds: unknown): FileTables {
  const ops: (readonly [TableOp, string, (readonly [string, string])[]])[] = [];
  for (const item of Array.isArray(cmds) ? cmds : []) {
    const cmd: unknown = isRecord(item) ? item["AlterTableCmd"] : undefined;
    if (!isRecord(cmd)) {
      continue;
    }
    if (cmd["subtype"] === "AT_AddColumn") {
      ops.push(["add", table, [...columnTypes([cmd["def"]])]]);
    } else if (
      cmd["subtype"] === "AT_DropColumn" &&
      typeof cmd["name"] === "string"
    ) {
      ops.push(["drop", table, [[cmd["name"], ""]]]);
    }
  }
  return ops;
}

function fileOps(node: SqlNode): FileTables {
  const table = relationName(node.node["relation"]);
  if (table === undefined) {
    return [];
  }
  if (node.kind === "CreateStmt") {
    return [["create", table, [...columnTypes(node.node["tableElts"])]]];
  }
  if (node.kind === "AlterTableStmt") {
    return alterOps(table, node.node["cmds"]);
  }
  if (
    node.kind === "RenameStmt" &&
    node.node["renameType"] === "OBJECT_COLUMN" &&
    typeof node.node["subname"] === "string" &&
    typeof node.node["newname"] === "string"
  ) {
    return [["rename", table, [[node.node["subname"], node.node["newname"]]]]];
  }
  return [];
}

/** A file the parser rejects creates no table here. */
const FILE_TABLES: SqlFactsReader<FileTables> = {
  name: "schema-tables",
  version: 2,
  read: async (text) => {
    let nodes: Awaited<ReturnType<typeof parseSqlFile>>;
    try {
      nodes = await parseSqlFile(text);
    } catch (error) {
      if (error instanceof SqlSyntaxError) {
        return [];
      }
      throw error;
    }
    return nodes.flatMap(fileOps);
  },
  revive: (value) => (isFileTables(value) ? value : undefined),
};

function applyOp(
  tables: Map<string, Map<string, string>>,
  [op, name, columns]: FileTables[number],
): void {
  if (op === "create") {
    tables.set(name, new Map(columns));
    return;
  }
  const table = tables.get(name);
  if (table === undefined) {
    return;
  }
  for (const [column, other] of columns) {
    switch (op) {
      case "add": {
        table.set(column, other);
        break;
      }
      case "drop": {
        table.delete(column);
        break;
      }
      case "rename": {
        table.set(other, table.get(column) ?? "");
        table.delete(column);
        break;
      }
      default: {
        const never: never = op;
        throw new Error(`unknown table op ${String(never)}`);
      }
    }
  }
}

/**
 * The tables `supabase/schemas` and `supabase/migrations` create, read from the
 * parsed `create table` statements and the column changes of `alter table`, in
 * the nearest Supabase project at or above `cwd`. A file the parser rejects is
 * skipped; the generated files under `permdock/` are not read.
 */
export async function schemaTables(cwd: string): Promise<SchemaTables> {
  const tables = new Map<string, Map<string, string>>();
  const supabase = supabaseDir(cwd);
  for (const dir of ["schemas", "migrations"]) {
    for (const file of sqlFiles(join(cwd, supabase, dir))) {
      const ops = await sqlFacts(FILE_TABLES, readFileSync(file, "utf8"));
      for (const op of ops) {
        applyOp(tables, op);
      }
    }
  }
  return tables;
}

/** `teamMember` to `team_members`, `category` to `categories`. */
export function pluralTableName(resource: string): string {
  const snake = resource
    .replaceAll(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .replaceAll("-", "_")
    .toLowerCase();
  if (/[^aeiou]y$/u.test(snake)) {
    return `${snake.slice(0, -1)}ies`;
  }
  if (/(s|x|z|ch|sh)$/u.test(snake)) {
    return `${snake}es`;
  }
  return `${snake}s`;
}

function qualified(table: string): string {
  return table.includes(".") ? table : `public.${table}`;
}

/** The internal type names Postgres reports, as the names a config writes. */
const TYPE_NAMES: Readonly<Record<string, string>> = {
  int4: "integer",
  int8: "bigint",
  int2: "smallint",
  varchar: "text",
  bpchar: "text",
};

export type SchemaDefaults = {
  /** Resources mapped to their snake_case plural table. */
  readonly tables: Readonly<Record<string, string>>;
  /** Scope id types read from the scope table's `id` column. */
  readonly scopeTypes: Readonly<Record<string, string>>;
  /** Resources with no entry whose table neither name finds. */
  readonly unknown: readonly {
    readonly resource: string;
    readonly tried: readonly string[];
  }[];
};

function tableEntryName(entry: RlsTable | undefined): string | undefined {
  if (typeof entry === "string") {
    return entry;
  }
  return typeof entry === "object" && "table" in entry
    ? entry.table
    : undefined;
}

/**
 * The `rls.tables` and `rls.scopeTypes` entries the schema files imply. A
 * resource with no entry maps to its snake_case plural when that table exists
 * and the verbatim name does not; a scope with no `scopeTypes` entry takes the
 * type of its table's `id` column.
 */
export function schemaDefaults(
  config: PermDockConfig,
  policy: Policy,
  tables: SchemaTables,
): SchemaDefaults {
  const written = config.rls?.tables ?? {};
  const mapped: Record<string, string> = {};
  const unknown: { resource: string; tried: readonly string[] }[] = [];
  for (const resource of [...policy.resources.keys()].toSorted()) {
    if (Object.hasOwn(written, resource)) {
      continue;
    }
    const plural = pluralTableName(resource);
    if (tables.has(qualified(resource))) {
      continue;
    }
    if (tables.has(qualified(plural))) {
      mapped[resource] = plural;
      continue;
    }
    unknown.push({ resource, tried: [resource, plural] });
  }
  const scopeTypes: Record<string, string> = {};
  for (const scope of scopeList(policy.scopes)) {
    if (config.rls?.scopeTypes?.[scope.name] !== undefined) {
      continue;
    }
    const table =
      tableEntryName(written[scope.name]) ??
      mapped[scope.name] ??
      (tables.has(qualified(pluralTableName(scope.name)))
        ? pluralTableName(scope.name)
        : scope.name);
    const type = tables.get(qualified(table))?.get("id");
    if (type !== undefined && type !== "") {
      scopeTypes[scope.name] = TYPE_NAMES[type] ?? type;
    }
  }
  return { tables: mapped, scopeTypes, unknown };
}

/**
 * The `rls.tables` and `rls.scopeTypes` entries the schema files would resolve
 * to the same value without them, as config paths.
 */
export function restatedSchemaDefaults(
  config: PermDockConfig,
  policy: Policy,
  tables: SchemaTables,
): readonly (readonly string[])[] {
  const rls = config.rls;
  if (rls === undefined || tables.size === 0) {
    return [];
  }
  const paths: (readonly string[])[] = [];
  for (const [resource, entry] of Object.entries(rls.tables ?? {})) {
    if (typeof entry !== "string") {
      continue;
    }
    const others = Object.fromEntries(
      Object.entries(rls.tables ?? {}).filter(([key]) => key !== resource),
    );
    const without = { ...config, rls: { ...rls, tables: others } };
    const inferred =
      schemaDefaults(without, policy, tables).tables[resource] ??
      (tables.has(qualified(resource)) ? resource : undefined);
    if (inferred !== undefined && qualified(inferred) === qualified(entry)) {
      paths.push(["rls", "tables", resource]);
    }
  }
  for (const [scope, type] of Object.entries(rls.scopeTypes ?? {})) {
    const others = Object.fromEntries(
      Object.entries(rls.scopeTypes ?? {}).filter(([key]) => key !== scope),
    );
    const without = { ...config, rls: { ...rls, scopeTypes: others } };
    if (schemaDefaults(without, policy, tables).scopeTypes[scope] === type) {
      paths.push(["rls", "scopeTypes", scope]);
    }
  }
  return paths;
}

/** `config` with the `rls.tables` and `rls.scopeTypes` the schema files imply. */
export async function withSchemaDefaults(
  cwd: string,
  config: PermDockConfig,
  policy: Policy,
  known?: Promise<SchemaTables>,
): Promise<PermDockConfig> {
  const rls = config.rls;
  if (rls === undefined) {
    return config;
  }
  const tables = await (known ?? schemaTables(cwd));
  if (tables.size === 0) {
    return config;
  }
  const defaults = schemaDefaults(config, policy, tables);
  const addTables = Object.keys(defaults.tables).length > 0;
  const addTypes = Object.keys(defaults.scopeTypes).length > 0;
  if (!addTables && !addTypes) {
    return config;
  }
  return {
    ...config,
    rls: {
      ...rls,
      ...(addTables ? { tables: { ...defaults.tables, ...rls.tables } } : {}),
      ...(addTypes
        ? { scopeTypes: { ...defaults.scopeTypes, ...rls.scopeTypes } }
        : {}),
    },
  };
}
