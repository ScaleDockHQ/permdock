import type { Policy } from "../../index.ts";
import type { CompiledBranch } from "../sql/compile.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { revealingLeaves } from "../../core/field-classes.ts";
import { jsonSchemaOf } from "../catalog-doc.ts";
import { configError } from "../core/errors.ts";
import { andSql, branchClauses, wrapSql } from "../sql/clauses.ts";
import {
  helperSchema,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { signedIn } from "../sql/shared.ts";
import { orSql } from "./policies.ts";

/** Names of the field-view objects. Part of the SQL contract. */
export const FIELD_VIEWS = {
  /** `<table>_visible`: the `security_invoker` view clients read. */
  view: "_visible",
  /**
   * `<table>_visible_fields`: the owner-rights companion `--revoke-columns`
   * adds.
   */
  companion: "_visible_fields",
  /** The companion's row-key column, joined to the base table's key. */
  key: "permdock_key",
  /** Marks the companion so doctor PD022 knows it reads as its owner on purpose. */
  comment: "permdock:field-companion",
  /** `<table>_mask(p_row)`: the row-masking function `fields: 'mask'` adds. */
  mask: "_mask",
  /** `<table>_public`: the anonymous allowlist view `publicFields` adds. */
  public: "_public",
  /**
   * Default jsonb column holding `{ "<col>": { "read", "write" } }` decisions
   * when opted in.
   */
  fieldsColumn: "permdock_fields",
} as const;

export type FieldColumn = {
  readonly name: string;
  /** `case when <mask> then col end`; absent when no grant limits the column. */
  readonly mask?: string;
  /** Write decision SQL expression when `fieldsColumn` is enabled. */
  readonly writeMask?: string;
};

export type FieldView = {
  readonly resource: string;
  readonly table: string;
  readonly view: string;
  /**
   * The row key; it always passes through so the view can be filtered and
   * joined.
   */
  readonly key: string;
  readonly columns: readonly FieldColumn[];
  /**
   * Postgres roles that read the view: `authenticated`, plus `anon` when an
   * `anon` branch reads the table.
   */
  readonly roles: readonly string[];
  /** Set with `--revoke-columns`. */
  readonly companion?: string;
  /** `<helper schema>.<table>_mask`, set with `fields: 'mask'`. */
  readonly maskFunction?: string;
  /** Opt-in jsonb column carrying per-field `{ read, write }` decisions. */
  readonly fieldsColumn?: string;
};

function covers(branch: CompiledBranch, column: string): boolean {
  return branch.fields === undefined || branch.fields.includes(column);
}

/**
 * A read grant that only shapes columns: a field-limited deny (it never denies
 * the row) or an allow with an empty list (it grants nothing). With field views
 * it leaves the row policy and lives in the view's masks.
 */
function fieldOnly(
  branch: CompiledBranch,
  shaped: { readonly reads: boolean; readonly writes: boolean },
): boolean {
  if (branch.fields === undefined) {
    return false;
  }
  const shapes =
    branch.command === "select"
      ? shaped.reads
      : (branch.command === "insert" || branch.command === "update") &&
        shaped.writes;
  return shapes && (branch.effect === "deny" || branch.fields.length === 0);
}

/**
 * Branches the row policies keep when field views (`reads`) or field-write
 * triggers (`writes`) compile; the rest move into the masks.
 */
export function rowBranches(
  branches: readonly CompiledBranch[],
  shaped: { readonly reads: boolean; readonly writes: boolean },
): CompiledBranch[] {
  return branches.filter((branch) => !fieldOnly(branch, shaped));
}

/**
 * Whether the reader is signed in, for branches with no helper call: a grant to
 * any signed-in user relies on `to authenticated` in its policy, which a view
 * does not have.
 */
function audience(
  ctx: RlsSqlContext,
  branch: CompiledBranch,
): string | undefined {
  if (branch.access !== undefined || branch.roles.length !== 1) {
    return undefined;
  }
  if (branch.roles[0] === "authenticated") {
    return signedIn(ctx);
  }
  return branch.roles[0] === "anon" ? `not (${signedIn(ctx)})` : undefined;
}

/**
 * A branch's condition for one row: `using` is the stored row (a read, or an
 * update's old row); `check` is the row being written (an insert).
 */
function clause(
  ctx: RlsSqlContext,
  branch: CompiledBranch,
  side: "using" | "check",
): string {
  return andSql(audience(ctx, branch), branchClauses(branch)[side]) ?? "true";
}

/**
 * `can(permission, row, { field })` in SQL: an allow that covers the column
 * holds for the row and no covering deny does. Every access term is the
 * uncorrelated helper call the row policy uses, so it runs once per statement.
 */
export function maskSql(
  ctx: RlsSqlContext,
  allows: readonly CompiledBranch[],
  denies: readonly CompiledBranch[],
  column: string,
  side: "using" | "check" = "using",
): string {
  const allowed = allows
    .filter((branch) => covers(branch, column))
    .map((branch) => clause(ctx, branch, side));
  if (allowed.length === 0) {
    return "false";
  }
  const denied = denies
    .filter((branch) => covers(branch, column))
    .map((branch) => clause(ctx, branch, side));
  const allow = orSql(allowed);
  if (denied.length === 0) {
    return allow;
  }
  const deny = orSql(denied);
  return allow === "true"
    ? `not ${wrapSql(deny)}`
    : `${wrapSql(allow)} and not ${wrapSql(deny)}`;
}

export function schemaColumns(
  policy: Policy,
  resource: string,
): readonly string[] | undefined {
  const node = policy.resources.get(resource);
  const schema = node === undefined ? null : jsonSchemaOf(node);
  // SAFETY: schema was checked to be a non-null object; properties stays unknown.
  const properties =
    schema !== null && typeof schema === "object"
      ? (schema as { readonly properties?: unknown }).properties
      : undefined;
  return properties !== null && typeof properties === "object"
    ? Object.keys(properties)
    : undefined;
}

export function viewName(table: string, suffix: string): string {
  return `${table}${suffix}`;
}

/**
 * `<helper schema>.<table><suffix>`: outside the Data API's schemas, so the
 * companion's owner rights reach clients only through the `_visible` join and
 * the mask function is neither an RPC nor a computed field.
 */
function helperObjectName(
  ctx: RlsSqlContext,
  table: string,
  suffix: string,
): string {
  const base = table.startsWith("public.")
    ? table.slice("public.".length)
    : table.replaceAll(".", "_");
  return `${helperSchema(ctx)}.${viewName(base, suffix)}`;
}

function classMaskSql(
  policy: Policy,
  ctx: RlsSqlContext,
  resource: string,
  column: string,
  classes: readonly string[],
  allBranches: readonly CompiledBranch[],
): string {
  let combined: string | undefined;
  for (const className of classes) {
    const revealKeys = new Set(
      revealingLeaves(policy, resource, className).map((leaf) => leaf.key),
    );
    const matching = allBranches.filter(
      (branch) =>
        branch.resource === resource &&
        branch.permissionKey !== undefined &&
        revealKeys.has(branch.permissionKey),
    );
    const allows = matching.filter(
      (branch) => branch.effect === "allow" && branch.fields?.length !== 0,
    );
    const denies = matching.filter((branch) => branch.effect === "deny");
    const term = maskSql(ctx, allows, denies, column);
    combined =
      combined === undefined ? term : (andSql(combined, term) ?? "false");
  }
  return combined ?? "false";
}

/**
 * One view per table whose read grants limit fields or whose resource declares
 * `fieldClasses`. A column is restricted when some read allow lists fields
 * without it, some read deny lists it, or it belongs to a field class; every
 * other column, and the row key, passes through unchanged.
 */
export function fieldViews(
  policy: Policy,
  ctx: RlsSqlContext,
  branches: readonly CompiledBranch[],
  options: {
    readonly revokeColumns: boolean;
    readonly helpersOnly?: boolean;
    readonly mask?: boolean;
    readonly fieldsColumn?: boolean | string;
    readonly actionBranches?: readonly CompiledBranch[];
  },
  warnings: string[],
): readonly FieldView[] {
  const fieldsColumn =
    options.fieldsColumn === true
      ? FIELD_VIEWS.fieldsColumn
      : typeof options.fieldsColumn === "string" && options.fieldsColumn !== ""
        ? options.fieldsColumn
        : undefined;
  if (fieldsColumn !== undefined) {
    quoteIdent(fieldsColumn);
  }
  const byTable = new Map<string, CompiledBranch[]>();
  const writesByTable = new Map<string, CompiledBranch[]>();
  for (const branch of branches) {
    if (branch.coverage === true) {
      continue;
    }
    if (branch.command === "select") {
      byTable.set(branch.table, [...(byTable.get(branch.table) ?? []), branch]);
    } else if (branch.command === "update" || branch.command === "insert") {
      writesByTable.set(branch.table, [
        ...(writesByTable.get(branch.table) ?? []),
        branch,
      ]);
    }
  }
  const allBranches = [...branches, ...(options.actionBranches ?? [])];
  const views: FieldView[] = [];
  for (const [table, reads] of byTable) {
    const allows = reads.filter(
      (branch) => branch.effect === "allow" && branch.fields?.length !== 0,
    );
    const denies = reads.filter((branch) => branch.effect === "deny");
    const resource = reads.find(
      (branch) => branch.resource !== undefined,
    )?.resource;
    const node =
      resource === undefined ? undefined : policy.resources.get(resource);
    const fieldClasses = node?.fieldClasses;
    const hasClasses =
      fieldClasses !== undefined && Object.keys(fieldClasses).length > 0;
    const limited =
      reads.some((branch) => branch.fields !== undefined) || hasClasses;
    if (!limited || allows.length === 0 || resource === undefined) {
      continue;
    }
    const names = schemaColumns(policy, resource);
    if (names === undefined) {
      throw configError(
        `PermDock CLI: rls.fields: '${options.mask === true ? "mask" : "views"}' needs the ${resource} schema's JSON Schema (Standard JSON Schema) to list the columns of ${table}`,
      );
    }
    const key = node?.id ?? "id";
    const classesOf = (column: string): readonly string[] => {
      if (fieldClasses === undefined) {
        return [];
      }
      const matched: string[] = [];
      for (const [className, fields] of Object.entries(fieldClasses)) {
        if (fields.includes(column)) {
          matched.push(className);
        }
      }
      return matched;
    };
    const restricted = (column: string): boolean =>
      column !== key &&
      (classesOf(column).length > 0 ||
        allows.some(
          (branch) =>
            branch.fields !== undefined && !branch.fields.includes(column),
        ) ||
        denies.some((branch) => branch.fields?.includes(column) === true));
    const writes = writesByTable.get(table) ?? [];
    const writeAllows = writes.filter(
      (branch) => branch.effect === "allow" && branch.fields?.length !== 0,
    );
    const writeDenies = writes.filter((branch) => branch.effect === "deny");
    const writeMaskFor = (column: string): string | undefined => {
      if (fieldsColumn === undefined) {
        return undefined;
      }
      if (writeAllows.length === 0) {
        return "false";
      }
      return maskSql(ctx, writeAllows, writeDenies, column, "using");
    };
    const columns = names.map((name): FieldColumn => {
      quoteIdent(name);
      const writeMask = writeMaskFor(name);
      const writePart = writeMask === undefined ? {} : { writeMask };
      if (!restricted(name)) {
        return { name, ...writePart };
      }
      const base = maskSql(ctx, allows, denies, name);
      const colClasses = classesOf(name);
      if (colClasses.length === 0) {
        return { name, mask: base, ...writePart };
      }
      const reveal = classMaskSql(
        policy,
        ctx,
        resource,
        name,
        colClasses,
        allBranches,
      );
      return {
        name,
        mask:
          base === "false" || reveal === "false"
            ? "false"
            : (andSql(base, reveal) ?? "false"),
        ...writePart,
      };
    });
    if (columns.every((column) => column.mask === undefined)) {
      continue;
    }
    const view = viewName(table, FIELD_VIEWS.view);
    if (
      allows.some(
        (branch) => branch.fields !== undefined && !branch.fields.includes(key),
      )
    ) {
      warnings.push(
        `field view ${view}: the key ${key} passes through, although a read grant on ${resource} omits it`,
      );
    }
    const hidden = columns
      .filter((column) => column.mask !== undefined)
      .map((column) => column.name);
    if (options.helpersOnly === true) {
      warnings.push(
        `field view ${view}: ${table} still returns ${hidden.join(", ")} to direct reads; revoke select on those columns from client roles in your own grants, or read them through a function`,
      );
    } else if (!options.revokeColumns) {
      warnings.push(
        `field view ${view}: ${table} still returns ${hidden.join(", ")} to direct reads; set rls.revokeColumns: true so clients read through the view`,
      );
    }
    views.push({
      resource,
      table,
      view,
      key,
      columns,
      roles: reads.some((branch) => branch.roles.includes("anon"))
        ? ["anon", "authenticated"]
        : ["authenticated"],
      ...(options.revokeColumns
        ? { companion: helperObjectName(ctx, table, FIELD_VIEWS.companion) }
        : {}),
      ...(options.mask === true
        ? { maskFunction: helperObjectName(ctx, table, FIELD_VIEWS.mask) }
        : {}),
      ...(fieldsColumn === undefined ? {} : { fieldsColumn }),
    });
  }
  return views;
}

/**
 * Columns of `view`'s table that `anon` and `authenticated` keep on the base
 * table with `--revoke-columns`.
 */
function readableColumns(view: FieldView): readonly string[] {
  return view.columns
    .filter((column) => column.mask === undefined)
    .map((column) => column.name);
}

function restrictedColumns(view: FieldView): readonly string[] {
  return view.columns
    .filter((column) => column.mask !== undefined)
    .map((column) => column.name);
}

function columnList(names: readonly string[]): string {
  return names.map(quoteIdent).join(", ");
}

function selectList(lines: readonly string[]): string {
  return lines.map((line) => `  ${line}`).join(",\n");
}

function grantView(name: string, roles: readonly string[]): string {
  return [
    `revoke all on table ${quoteQualified(name)} from anon, authenticated, public;`,
    `grant select on table ${quoteQualified(name)} to ${roles.join(", ")};`,
  ].join("\n");
}

function boolExprSql(mask: string | undefined, defaultTrue: boolean): string {
  if (mask === undefined) {
    return defaultTrue ? "true" : "false";
  }
  if (mask === "true" || mask === "false") {
    return mask;
  }
  return `coalesce((${mask}), false)`;
}

function fieldsDecisionJsonSql(
  view: FieldView,
  restrictedMasked: boolean,
): string {
  const pairs = view.columns.map((column) => {
    const readExpr =
      column.mask === undefined
        ? "true"
        : restrictedMasked
          ? "false"
          : boolExprSql(column.mask, false);
    const writeExpr = boolExprSql(column.writeMask, false);
    return `${quoteLiteral(column.name)}, pg_catalog.jsonb_build_object('read', ${readExpr}, 'write', ${writeExpr})`;
  });
  return `pg_catalog.jsonb_build_object(${pairs.join(", ")})`;
}

function inlineViewSql(view: FieldView): string {
  const targets = [
    ...view.columns.map((column) =>
      column.mask === undefined
        ? quoteIdent(column.name)
        : `case when ${column.mask} then ${quoteIdent(column.name)} end as ${quoteIdent(column.name)}`,
    ),
    ...(view.fieldsColumn === undefined
      ? []
      : [
          `${fieldsDecisionJsonSql(view, false)} as ${quoteIdent(view.fieldsColumn)}`,
        ]),
  ];
  return `create or replace view ${quoteQualified(view.view)} with (security_invoker = true) as
select
${selectList(targets)}
from ${quoteQualified(view.table)};`;
}

function companionSql(view: FieldView, companion: string): string {
  const restricted = view.columns.filter((column) => column.mask !== undefined);
  const targets = [
    `${quoteIdent(view.key)} as ${quoteIdent(FIELD_VIEWS.key)}`,
    ...restricted.map(
      (column) =>
        `case when ${column.mask} then ${quoteIdent(column.name)} end as ${quoteIdent(column.name)}`,
    ),
    ...(view.fieldsColumn === undefined
      ? []
      : [
          `${fieldsDecisionJsonSql(view, false)} as ${quoteIdent(view.fieldsColumn)}`,
        ]),
  ];
  const any = orSql(restricted.map((column) => column.mask ?? "false"));
  const name = companion.slice(0, companion.indexOf("."));
  const schema = quoteIdent(name);
  const usage =
    name === "public"
      ? ""
      : `create schema if not exists ${schema};
revoke all on schema ${schema} from public;
grant usage on schema ${schema} to ${view.roles.join(", ")};
`;
  return `${usage}create or replace view ${quoteQualified(companion)} with (security_barrier = true) as
select
${selectList(targets)}
from ${quoteQualified(view.table)}
where ${any};
comment on view ${quoteQualified(companion)} is ${quoteLiteral(`${FIELD_VIEWS.comment} ${view.view}`)};`;
}

function joinedViewSql(view: FieldView, companion: string): string {
  const targets = [
    ...view.columns.map((column) =>
      column.mask === undefined
        ? `t.${quoteIdent(column.name)}`
        : `f.${quoteIdent(column.name)}`,
    ),
    ...(view.fieldsColumn === undefined
      ? []
      : [
          `coalesce(f.${quoteIdent(view.fieldsColumn)}, ${fieldsDecisionJsonSql(view, true)}) as ${quoteIdent(view.fieldsColumn)}`,
        ]),
  ];
  return `create or replace view ${quoteQualified(view.view)} with (security_invoker = true) as
select
${selectList(targets)}
from ${quoteQualified(view.table)} t
left join ${quoteQualified(companion)} f on f.${quoteIdent(FIELD_VIEWS.key)} = t.${quoteIdent(view.key)};`;
}

/**
 * `select` on only the unrestricted columns (and the key) of the base table,
 * for `--revoke-columns`.
 */
export function columnGrantSql(view: FieldView, role: string): string {
  return `grant select (${columnList(readableColumns(view))}) on table ${quoteQualified(view.table)} to ${role};`;
}

export function columnRevokeSql(view: FieldView): string {
  return `revoke select (${columnList(restrictedColumns(view))}) on table ${quoteQualified(view.table)} from anon, authenticated;`;
}

/**
 * `<table>_mask(p_row)`: the row with each restricted column the caller may not
 * read set to null, by the same masks as the view. It reads only the row it is
 * given, so its caller decides which rows; `security invoker`, because it needs
 * nothing beyond the helpers the masks call. The body names the parameter `$1`,
 * since a column called `p_row` would shadow the name.
 */
function maskFunctionSql(view: FieldView, fn: string): string {
  const table = quoteQualified(view.table);
  const name = quoteQualified(fn);
  const nulls = view.columns.flatMap((column) =>
    column.mask === undefined
      ? []
      : [
          `case when ${column.mask} then '{}'::jsonb else pg_catalog.jsonb_build_object(${quoteLiteral(column.name)}, null) end`,
        ],
  );
  return `-- ${fn}: a row of ${view.table} with ${restrictedColumns(view).join(", ")} null unless a read grant covers the column for the row, for SQL that reads ${view.table} without ${view.view}
create or replace function ${name}(p_row ${table})
returns ${table}
language sql
stable
security invoker
set search_path = ''
as $$
  select pg_catalog.jsonb_populate_record(
    $1,
    ${nulls.join("\n    || ")}
  )
  from (select ($1).*) r
$$;
revoke all on function ${name}(${table}) from public, anon, authenticated;
grant execute on function ${name}(${table}) to ${view.roles.join(", ")};`;
}

/**
 * The view SQL: the `security_invoker` view, and with `--revoke-columns` the
 * owner-rights companion it joins for the restricted columns. The companion
 * masks every column with the full field decision and keeps only rows where one
 * is readable, so reading it directly shows nothing `pick` would not.
 */
export function fieldViewsSql(views: readonly FieldView[]): string {
  return views
    .map((view) => {
      const head = `-- field view over ${view.table}: ${restrictedColumns(view).join(", ")} read as null unless a read grant covers the column for the row`;
      const mask =
        view.maskFunction === undefined
          ? []
          : [maskFunctionSql(view, view.maskFunction)];
      if (view.companion === undefined) {
        return [
          head,
          inlineViewSql(view),
          grantView(view.view, view.roles),
          ...mask,
        ].join("\n");
      }
      return [
        head,
        `-- ${view.companion} reads ${view.table} as its owner; ${view.view} reads the rows as the caller and joins it`,
        companionSql(view, view.companion),
        grantView(view.companion, view.roles),
        joinedViewSql(view, view.companion),
        grantView(view.view, view.roles),
        ...mask,
      ].join("\n");
    })
    .join("\n\n");
}

/**
 * `<table>_public` views for resources declaring `publicFields`: a strict
 * anonymous allowlist view granted to `anon, authenticated`.
 */
export function publicViewsSql(
  policy: Policy,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  const parts: string[] = [];
  for (const [resource, node] of policy.resources) {
    const fields = node.publicFields;
    if (fields === undefined || fields.length === 0) {
      continue;
    }
    const table = tables?.[resource] ?? `public.${resource}`;
    const view = viewName(table, FIELD_VIEWS.public);
    const cols = fields.map((field) => quoteIdent(field)).join(", ");
    parts.push(
      `-- public view over ${table}: exposes only publicFields (${fields.join(", ")})
create or replace view ${quoteQualified(view)}
  with (security_invoker = true) as
select ${cols}
from ${quoteQualified(table)};
grant select on ${quoteQualified(view)} to anon, authenticated;`,
    );
  }
  return parts.join("\n\n");
}
