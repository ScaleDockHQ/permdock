import type { Policy } from "../../index.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";
import type { RlsActions } from "../types.ts";

import { isRecord } from "../../core/compact.ts";
import { jsonSchemaOf } from "../catalog-doc.ts";
import { outFiles } from "../core/output-files.ts";
import { sqlFiles } from "../files.ts";
import {
  FIELD_WRITES,
  RERUNNABLE_UUID_OSSP,
  RERUNNABLE_VOLATILE,
} from "../rls/field-writes.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { SqlSyntaxError, parseSqlFile, sqlCalls } from "../sql/ast.ts";
import { commandFor, tableFor } from "../sql/compile.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { tableNames } from "../sql/tables.ts";
import { triggeredTables } from "./assignments.ts";
import { policyOf } from "./inputs.ts";

/**
 * Columns of `resource` a field-limited write grant can refuse: missing from an
 * allow's list, or on a deny's.
 */
function restrictedColumns(
  policy: Policy,
  resource: string,
  actions: RlsActions | undefined,
  commands: readonly string[] = ["update", "insert"],
): readonly string[] {
  const writes = policy.grants.filter((grant) => {
    const command = commandFor(grant.permission.action, actions);
    return (
      grant.permission.resource === resource &&
      grant.fields !== undefined &&
      command !== undefined &&
      commands.includes(command)
    );
  });
  const node = policy.resources.get(resource);
  const schema = node === undefined ? null : jsonSchemaOf(node);
  // SAFETY: schema was checked to be a non-null object; properties stays unknown.
  const properties =
    schema !== null && typeof schema === "object"
      ? (schema as { readonly properties?: unknown }).properties
      : undefined;
  const columns =
    properties !== null && typeof properties === "object"
      ? Object.keys(properties)
      : [...new Set(writes.flatMap((grant) => grant.fields ?? []))];
  return columns.filter((column) =>
    writes.some((grant) =>
      grant.effect === "deny"
        ? (grant.fields ?? []).includes(column)
        : !(grant.fields ?? []).includes(column),
    ),
  );
}

/**
 * PD161: `rls.fieldWrites` guards a table whose `update` or `create` grants
 * limit fields, but no migration or the RLS generator output creates its
 * `_permdock_field_writes` trigger, so a client may write any column there.
 */
export async function pd161(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const rls = input.config.rls;
  if (rls?.fieldWrites !== true) {
    return [];
  }
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const resources = [
    ...new Set(
      policy.grants
        .filter((grant) => grant.fields !== undefined)
        .map((grant) => grant.permission.resource),
    ),
  ].toSorted();
  const found = triggeredTables(input, FIELD_WRITES.trigger);
  const findings: DoctorFinding[] = [];
  for (const resource of resources) {
    const columns = restrictedColumns(policy, resource, rls.actions);
    if (columns.length === 0 || rls.tables?.[resource] === false) {
      continue;
    }
    const table = tableFor(resource, tableNames(rls.tables));
    if (!found.has(tableKey(table))) {
      findings.push({
        code: "PD161",
        severity: "warning",
        message: `rls.fieldWrites guards ${columns.join(", ")} on ${table}, but no migration creates its ${FIELD_WRITES.trigger} trigger, so a client that may update ${table} may write those columns`,
        fix: "run permdock generate --only rls and apply its output in a migration, or set rls.out or doctor.migrations to where it lives",
      });
    }
  }
  return findings;
}

/** Calls a default may hold and still run again: the generator's list. */
const RERUNNABLE: ReadonlySet<string> = new Set<string>([
  ...RERUNNABLE_VOLATILE,
  ...RERUNNABLE_UUID_OSSP,
]);

/**
 * Immutable or stable functions a project calls in defaults without creating
 * them: Supabase's `auth` readers and common built-ins.
 */
const KNOWN_STABLE: ReadonlySet<string> = new Set([
  "auth.uid",
  "auth.jwt",
  "auth.role",
  "auth.email",
  "current_setting",
  "timezone",
  "date_trunc",
  "lower",
  "upper",
  "concat",
  "format",
  "to_char",
  "jsonb_build_object",
  "json_build_object",
  "jsonb_build_array",
]);

/** Integer types whose default draws from a sequence the column owns. */
const SERIAL_TYPES: ReadonlySet<string> = new Set([
  "serial",
  "serial4",
  "serial8",
  "bigserial",
  "smallserial",
  "serial2",
]);

type ColumnDefault = { readonly expr: unknown; readonly file: string };

function names(list: unknown): readonly string[] {
  return Array.isArray(list)
    ? list.flatMap((item: unknown) => {
        const string: unknown = isRecord(item) ? item["String"] : undefined;
        return isRecord(string) && typeof string["sval"] === "string"
          ? [string["sval"].toLowerCase()]
          : [];
      })
    : [];
}

function relationKey(relation: unknown): string | undefined {
  if (!isRecord(relation) || typeof relation["relname"] !== "string") {
    return undefined;
  }
  const schema =
    typeof relation["schemaname"] === "string"
      ? relation["schemaname"]
      : "public";
  return tableKey(`${schema}.${relation["relname"]}`);
}

/** The default a column definition sets, or none for an owned sequence. */
function columnDefault(column: Readonly<Record<string, unknown>>): unknown {
  const type = isRecord(column["typeName"])
    ? names(column["typeName"]["names"]).at(-1)
    : undefined;
  if (type !== undefined && SERIAL_TYPES.has(type)) {
    return undefined;
  }
  let expr: unknown;
  for (const item of Array.isArray(column["constraints"])
    ? column["constraints"]
    : []) {
    const constraint: unknown = isRecord(item) ? item["Constraint"] : undefined;
    if (!isRecord(constraint)) {
      continue;
    }
    if (constraint["contype"] === "CONSTR_IDENTITY") {
      return undefined;
    }
    if (constraint["contype"] === "CONSTR_DEFAULT") {
      expr = constraint["raw_expr"];
    }
  }
  return expr;
}

function records(
  list: unknown,
  key: string,
): Readonly<Record<string, unknown>>[] {
  return Array.isArray(list)
    ? list.flatMap((item: unknown) => {
        const inner: unknown = isRecord(item) ? item[key] : undefined;
        return isRecord(inner) ? [inner] : [];
      })
    : [];
}

/** The volatility a `create function` declares, `volatile` when unset. */
function declaredVolatility(node: Readonly<Record<string, unknown>>): string {
  const option = records(node["options"], "DefElem").find(
    (element) => element["defname"] === "volatility",
  );
  const arg: unknown = option?.["arg"];
  const string: unknown = isRecord(arg) ? arg["String"] : undefined;
  return isRecord(string) && typeof string["sval"] === "string"
    ? string["sval"]
    : "volatile";
}

/** The column default changes one `create table` or `alter table` makes. */
function defaultChanges(
  kind: string,
  node: Readonly<Record<string, unknown>>,
): readonly (readonly [string, unknown])[] {
  if (kind === "CreateStmt") {
    return records(node["tableElts"], "ColumnDef").flatMap((column) =>
      typeof column["colname"] === "string"
        ? [[column["colname"], columnDefault(column)] as const]
        : [],
    );
  }
  if (kind === "AlterTableStmt") {
    return records(node["cmds"], "AlterTableCmd").flatMap((cmd) =>
      cmd["subtype"] === "AT_ColumnDefault" && typeof cmd["name"] === "string"
        ? [[cmd["name"], cmd["def"]] as const]
        : [],
    );
  }
  return [];
}

async function fileNodes(
  text: string,
): Promise<Awaited<ReturnType<typeof parseSqlFile>>> {
  try {
    return await parseSqlFile(text);
  } catch (error) {
    if (error instanceof SqlSyntaxError) {
      return [];
    }
    throw error;
  }
}

/**
 * The column defaults the project's SQL sets, last statement wins, and the
 * volatility each function it creates declares (`volatile` when unset).
 */
async function schemaDefaults(
  input: DoctorInput,
): Promise<{
  readonly defaults: ReadonlyMap<string, ColumnDefault>;
  readonly volatility: ReadonlyMap<string, string>;
}> {
  const defaults = new Map<string, ColumnDefault>();
  const volatility = new Map<string, string>();
  const out = input.config.rls?.out ?? "rls.sql";
  const files = sqlFiles(input.cwd, [
    ...(input.config.doctor?.migrations ?? MIGRATION_DIRS),
    ...outFiles(out).filter((file) => file.endsWith(".sql")),
  ]);
  const read = filesOf(input);
  for (const file of files) {
    for (const node of await fileNodes(read.read(file))) {
      if (node.kind === "CreateFunctionStmt") {
        const name = names(node.node["funcname"]).at(-1);
        if (name !== undefined) {
          volatility.set(name, declaredVolatility(node.node));
        }
        continue;
      }
      const table = relationKey(node.node["relation"]);
      for (const [column, expr] of table === undefined
        ? []
        : defaultChanges(node.kind, node.node)) {
        const key = `${table ?? ""}.${column}`;
        if (expr === undefined) {
          defaults.delete(key);
        } else {
          defaults.set(key, { expr, file });
        }
      }
    }
  }
  return { defaults, volatility };
}

/**
 * The calls of a default the field-writes trigger will not run again: any call
 * other than an immutable or stable function the project creates or a listed
 * clock, random or uuid generator, and every call when a sub-select holds it.
 */
function unsafeCalls(
  expr: unknown,
  volatility: ReadonlyMap<string, string>,
): readonly string[] {
  return sqlCalls(expr).flatMap((call) => {
    const name = call.name.at(-1) ?? "";
    const full = call.name.join(".");
    const declared = volatility.get(name);
    const safe =
      !call.inSubquery &&
      (declared === undefined
        ? RERUNNABLE.has(name) ||
          KNOWN_STABLE.has(full) ||
          KNOWN_STABLE.has(name)
        : declared === "immutable" || declared === "stable");
    return safe ? [] : [call.name.join(".")];
  });
}

/**
 * PD166: `rls.fieldWrites` guards a column on insert whose default calls a
 * function the trigger will not run again (`nextval` of a sequence the column
 * does not own, a volatile function of the application), so it cannot tell the
 * default's value from a client's: every insert that may not write the column
 * is refused.
 */
export async function pd166(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const rls = input.config.rls;
  if (rls?.fieldWrites !== true) {
    return [];
  }
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const resources = [
    ...new Set(
      policy.grants
        .filter((grant) => grant.fields !== undefined)
        .map((grant) => grant.permission.resource),
    ),
  ].toSorted();
  const guarded = resources.flatMap((resource) => {
    const columns = restrictedColumns(policy, resource, rls.actions, [
      "insert",
    ]);
    return columns.length === 0 || rls.tables?.[resource] === false
      ? []
      : [
          {
            table: tableKey(tableFor(resource, tableNames(rls.tables))),
            columns,
          },
        ];
  });
  if (guarded.length === 0) {
    return [];
  }
  const { defaults, volatility } = await schemaDefaults(input);
  const findings: DoctorFinding[] = [];
  for (const { table, columns } of guarded) {
    for (const column of columns) {
      const found = defaults.get(`${table}.${column}`);
      const calls =
        found === undefined ? [] : unsafeCalls(found.expr, volatility);
      if (calls.length === 0) {
        continue;
      }
      findings.push({
        code: "PD166",
        severity: "warning",
        target: `${table}.${column}`,
        message: `${found?.file ?? table}: the default of ${table}.${column} calls ${[...new Set(calls)].join(", ")}, which the field-writes trigger never runs again, so it cannot tell the default from a client value and refuses every insert by a client that may not write ${column}`,
        fix: `let the create grant list ${column}, or drop the default and set ${column} in a before insert trigger whose name sorts after ${FIELD_WRITES.trigger}; mark a function of yours stable or immutable if it changes nothing`,
      });
    }
  }
  return findings;
}
