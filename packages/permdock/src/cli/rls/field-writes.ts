import type { Policy } from "../../index.ts";
import type { CompiledBranch } from "../sql/compile.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { configError } from "../core/errors.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { CLIENT_ROLES } from "./assignments.ts";
import { maskSql, schemaColumns } from "./fields.ts";

/** Names of the field-write objects. Part of the SQL contract. */
export const FIELD_WRITES = {
  /**
   * The trigger on each guarded table. A `before` row trigger fires in name
   * order, so the leading underscore (it sorts before every lower-case name)
   * makes it see the client's own values before any of the application's
   * triggers rewrite a column (`updated_at`).
   */
  trigger: "_permdock_field_writes",
  /** `permdock_<table>_field_writes()`, in the helper schema. */
  function: "field_writes",
  /** The shared default lookup an insert check uses. */
  defaultOf: "permdock_column_default",
  /** Whether an insert supplied a column: true, false or null (cannot tell). */
  writtenOf: "permdock_column_written",
  /** The session's current value of a column's identity or serial sequence. */
  sequenceOf: "permdock_column_sequence_value",
  /** The SQLSTATE hint of the refusal. */
  hint: "field-not-writable",
} as const;

type Command = "insert" | "update";

/** One column a write grant restricts, with its `can(..., { field })` mask. */
export type FieldWriteColumn = {
  readonly name: string;
  readonly command: Command;
  /** `false` when no grant covers the column: every change is refused. */
  readonly mask: string;
};

export type FieldWriteGuard = {
  readonly resource: string;
  readonly table: string;
  readonly function: string;
  readonly columns: readonly FieldWriteColumn[];
};

/** `permdock_<table>_field_writes` for `public.invoice`. */
function fieldWritesFunction(table: string): string {
  const base = table.startsWith("public.")
    ? table.slice("public.".length)
    : table.replaceAll(".", "_");
  return `permdock_${base}_${FIELD_WRITES.function}`;
}

function restrictedColumns(
  ctx: RlsSqlContext,
  policy: Policy,
  table: string,
  command: Command,
  branches: readonly CompiledBranch[],
): readonly FieldWriteColumn[] {
  const allows = branches.filter(
    (branch) => branch.effect === "allow" && branch.fields?.length !== 0,
  );
  const denies = branches.filter((branch) => branch.effect === "deny");
  const resource = branches.find(
    (branch) => branch.resource !== undefined,
  )?.resource;
  if (
    allows.length === 0 ||
    resource === undefined ||
    !branches.some((branch) => branch.fields !== undefined)
  ) {
    return [];
  }
  const names = schemaColumns(policy, resource);
  if (names === undefined) {
    throw configError(
      `PermDock CLI: rls.fieldWrites needs the ${resource} schema's JSON Schema (Standard JSON Schema) to list the columns of ${table}`,
    );
  }
  const side = command === "insert" ? "check" : "using";
  const restricted = (column: string): boolean =>
    allows.some(
      (branch) =>
        branch.fields !== undefined && !branch.fields.includes(column),
    ) || denies.some((branch) => branch.fields?.includes(column) === true);
  return names.flatMap((name): FieldWriteColumn[] => {
    quoteIdent(name);
    if (!restricted(name)) {
      return [];
    }
    const mask = maskSql(ctx, allows, denies, name, side);
    // A mask that always holds can never refuse a change.
    return mask === "true" ? [] : [{ name, command, mask }];
  });
}

/**
 * The tables whose `update` or `create` grants limit fields, with the columns
 * each limits. A column is restricted when some allow of the command lists
 * fields without it or some deny lists it; every other column is never
 * checked.
 */
export function fieldWriteGuards(
  policy: Policy,
  ctx: RlsSqlContext,
  branches: readonly CompiledBranch[],
): readonly FieldWriteGuard[] {
  const byTable = new Map<string, Map<Command, CompiledBranch[]>>();
  for (const branch of branches) {
    if (branch.command !== "insert" && branch.command !== "update") {
      continue;
    }
    const commands =
      byTable.get(branch.table) ?? new Map<Command, CompiledBranch[]>();
    commands.set(branch.command, [
      ...(commands.get(branch.command) ?? []),
      branch,
    ]);
    byTable.set(branch.table, commands);
  }
  const guards: FieldWriteGuard[] = [];
  for (const [table, commands] of byTable) {
    const columns = [...commands].flatMap(([command, list]) =>
      restrictedColumns(ctx, policy, table, command, list),
    );
    const resource = [...commands.values()]
      .flat()
      .find((branch) => branch.resource !== undefined)?.resource;
    if (columns.length > 0 && resource !== undefined) {
      guards.push({
        resource,
        table,
        function: fieldWritesFunction(table),
        columns,
      });
    }
  }
  return guards.toSorted((a, b) => a.table.localeCompare(b.table));
}

function changed(column: string): string {
  const key = quoteLiteral(column);
  return `(v_new -> ${key}) is distinct from (v_old -> ${key})`;
}

/**
 * Whether an insert supplied the column, from the status `v_written` holds:
 * unknown (a volatile default) counts, so the mask runs.
 */
function written(column: string): string {
  return `coalesce((v_written ->> ${quoteLiteral(column)})::boolean, true)`;
}

/**
 * The insert statuses of the restricted columns, one call each: true when the
 * client sent the value, false when the database filled it in, null when a
 * volatile default (`gen_random_uuid()`) makes the two look alike.
 */
function writtenSql(
  ctx: RlsSqlContext,
  columns: readonly FieldWriteColumn[],
): string {
  const fn = qualified(ctx, FIELD_WRITES.writtenOf);
  const names = [...new Set(columns.map((column) => column.name))];
  return `    v_written := jsonb_build_object(${names
    .map((name) => {
      const key = quoteLiteral(name);
      return `${key}, ${fn}(tg_relid, ${key}, v_new -> ${key})`;
    })
    .join(", ")});
`;
}

/**
 * A refused insert keeps no client value in a column whose status is unknown:
 * the column gets a fresh evaluation of its default instead, so the stored
 * value is one the database chose.
 */
function resetSql(
  ctx: RlsSqlContext,
  group: readonly FieldWriteColumn[],
): string {
  const fn = qualified(ctx, FIELD_WRITES.defaultOf);
  return group
    .map((column) => {
      const key = quoteLiteral(column.name);
      return `
        if (v_written -> ${key}) = 'null'::jsonb then
          new := jsonb_populate_record(new, jsonb_build_object(${key}, ${fn}(tg_relid, ${key})));
        end if;`;
    })
    .join("");
}

/**
 * Columns of one command that share a mask, so the mask runs once per group and
 * only when some column of the group changed.
 */
function groups(
  columns: readonly FieldWriteColumn[],
): readonly (readonly FieldWriteColumn[])[] {
  const byMask = new Map<string, FieldWriteColumn[]>();
  for (const column of columns) {
    byMask.set(column.mask, [...(byMask.get(column.mask) ?? []), column]);
  }
  return [...byMask.values()];
}

function groupSql(
  ctx: RlsSqlContext,
  guard: FieldWriteGuard,
  group: readonly FieldWriteColumn[],
  command: Command,
): string {
  const insert = command === "insert";
  const row = insert ? "new" : "old";
  const touched = insert ? written : changed;
  const list = group.map((column) => column.name);
  const any = list.map((name) => `(${touched(name)})`).join("\n       or ");
  const refused = (name: string): string =>
    insert ? `(v_written ->> ${quoteLiteral(name)})::boolean` : changed(name);
  const first = list
    .map((name) => `when ${refused(name)} then ${quoteLiteral(name)}`)
    .join("\n          ");
  const mask = group[0]?.mask ?? "false";
  const raise = `raise exception using
        errcode = '42501',
        hint = ${quoteLiteral(FIELD_WRITES.hint)},
        column = v_column,
        message = ${quoteLiteral(`permdock: ${guard.table}.`)} || v_column || ' is not writable';`;
  const refuse = insert
    ? `v_column := case ${first} end;
      if v_column is not null then
        ${raise}
      end if;${resetSql(ctx, group)}`
    : `v_column := case ${first} end;
      ${raise}`;
  if (mask === "false") {
    return `    if ${any} then
      ${refuse}
    end if;`;
  }
  return `    if ${any} then
      select coalesce(${mask}, false) into v_ok from (select ${row}.*) r;
      if not v_ok then
        ${refuse}
      end if;
    end if;`;
}

/**
 * One `before` row trigger per guarded table. It runs for the client roles only
 * (`current_user`, as the assignment triggers), so the table owner, a `security
 * definer` function and a backend role write freely. It diffs `old` and `new`
 * first and evaluates a mask, the same uncorrelated helper calls the row
 * policies make, only for a restricted column that changed.
 */
export function fieldWritesSql(
  ctx: RlsSqlContext,
  guards: readonly FieldWriteGuard[],
): string {
  if (guards.length === 0) {
    return "";
  }
  const clients = `current_user::text = any(array[${CLIENT_ROLES.map(quoteLiteral).join(", ")}])`;
  const inserts = guards.some((guard) =>
    guard.columns.some((column) => column.command === "insert"),
  );
  const chunks = guards.map((guard) => {
    const fn = qualified(ctx, quoteIdent(guard.function));
    const target = quoteQualified(guard.table);
    const columns = (command: Command): readonly FieldWriteColumn[] =>
      guard.columns.filter((column) => column.command === command);
    const events = [
      ...(columns("insert").length > 0 ? ["insert"] : []),
      ...(columns("update").length > 0 ? ["update"] : []),
    ];
    const branch = (command: Command): string =>
      columns(command).length === 0
        ? ""
        : `  if tg_op = '${command.toUpperCase()}' then
${command === "update" ? "    v_old := to_jsonb(old);\n" : writtenSql(ctx, columns(command))}${groups(
            columns(command),
          )
            .map((group) => groupSql(ctx, guard, group, command))
            .join("\n")}
  end if;
`;
    const body = `${branch("update")}${branch("insert")}`;
    return `-- ${guard.table}: a client write changes only the columns its write grants cover (${[...new Set(guard.columns.map((column) => column.name))].join(", ")})
create or replace function ${fn}()
returns trigger
language plpgsql
volatile
security invoker
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_new jsonb := to_jsonb(new);
  v_old jsonb;
  v_written jsonb;
  v_ok boolean;
  v_column text;
begin
  if not (${clients}) then
    return new;
  end if;
${body}  return new;
end;
$$;
revoke execute on function ${fn}() from public, anon, authenticated;
drop trigger if exists ${quoteIdent(FIELD_WRITES.trigger)} on ${target};
create trigger ${quoteIdent(FIELD_WRITES.trigger)}
  before ${events.join(" or ")} on ${target}
  for each row execute function ${fn}();`;
  });
  const lookup = inserts ? `${defaultLookupSql(ctx)}\n\n` : "";
  return `${lookup}${chunks.join("\n\n")}\n`;
}

/**
 * `permdock_column_default(p_table, p_column)`: the column's default as jsonb
 * (null with none), evaluated now. `permdock_column_written(p_table, p_column,
 * p_value)`: whether an insert supplied `p_value`. A Postgres `before` trigger
 * sees the row after defaults are filled in, so it compares: an identity or
 * owned serial column with the session's current value of its sequence (exact,
 * no value consumed), any other column with a fresh evaluation of its default.
 * When a second evaluation differs from the first the default is volatile and
 * the answer is null. `permdock_column_sequence_value` reads that current value
 * as the definer: an identity sequence needs no client grant to fill a row,
 * while `currval` needs one, and `currval` only returns a value this session
 * drew.
 */
function defaultLookupSql(ctx: RlsSqlContext): string {
  const fn = qualified(ctx, FIELD_WRITES.defaultOf);
  const writtenFn = qualified(ctx, FIELD_WRITES.writtenOf);
  const sequenceFn = qualified(ctx, FIELD_WRITES.sequenceOf);
  return `create or replace function ${fn}(p_table regclass, p_column text)
returns jsonb
language plpgsql
volatile
security invoker
set search_path = ''
as $$
declare
  v_expr text;
  v_type text;
  v_value jsonb;
begin
  select pg_catalog.pg_get_expr(d.adbin, d.adrelid), pg_catalog.format_type(a.atttypid, a.atttypmod)
    into v_expr, v_type
  from pg_catalog.pg_attribute a
  join pg_catalog.pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
  where a.attrelid = p_table and a.attname = p_column and not a.attisdropped;
  if v_expr is null then
    return null;
  end if;
  execute pg_catalog.format('select pg_catalog.to_jsonb((%s)::%s)', v_expr, v_type) into v_value;
  return v_value;
end;
$$;
revoke execute on function ${fn}(regclass, text) from public;
grant execute on function ${fn}(regclass, text) to anon, authenticated;

create or replace function ${sequenceFn}(p_table regclass, p_column text)
returns bigint
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_sequence text := pg_catalog.pg_get_serial_sequence(p_table::text, p_column);
begin
  if v_sequence is null then
    return null;
  end if;
  return pg_catalog.currval(v_sequence::regclass);
exception when object_not_in_prerequisite_state then
  return null;
end;
$$;
revoke execute on function ${sequenceFn}(regclass, text) from public;
grant execute on function ${sequenceFn}(regclass, text) to anon, authenticated;

create or replace function ${writtenFn}(p_table regclass, p_column text, p_value jsonb)
returns boolean
language plpgsql
volatile
security invoker
set search_path = ''
as $$
declare
  v_first jsonb;
  v_second jsonb;
begin
  if p_value is null or p_value = 'null'::jsonb then
    return false;
  end if;
  if pg_catalog.pg_get_serial_sequence(p_table::text, p_column) is not null then
    return p_value is distinct from pg_catalog.to_jsonb(${sequenceFn}(p_table, p_column));
  end if;
  v_first := ${fn}(p_table, p_column);
  if v_first is null then
    return true;
  end if;
  if v_first = p_value then
    return false;
  end if;
  v_second := ${fn}(p_table, p_column);
  if v_second is distinct from v_first then
    return null;
  end if;
  return true;
end;
$$;
revoke execute on function ${writtenFn}(regclass, text, jsonb) from public;
grant execute on function ${writtenFn}(regclass, text, jsonb) to anon, authenticated;`;
}
