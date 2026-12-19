import { createHash } from "node:crypto";

import type { Condition } from "../../conditions/ast.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { isConditionClock, isConditionRef } from "../../conditions/ast.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { scopeTable } from "../sql/names.ts";
import { quoteIdent, quoteTable } from "../sql/quote.ts";

/**
 * An index a generated policy or helper needs, its first column the one it
 * filters on.
 */
export type IndexTarget = {
  readonly table: string;
  readonly columns: readonly string[];
  /**
   * Columns carried in the index leaf, so a helper that reads them is an
   * index-only scan (`include`).
   */
  readonly include?: readonly string[];
  /** The predicate of a partial index, written as SQL. */
  readonly where?: string;
};

/** Postgres truncates identifiers longer than this, in bytes. */
const MAX_IDENT = 63;

/**
 * The row fields `condition` compares with the subject, a claim or a membership
 * (`ownerId: principal.id`, `memberOf`), through `and` and `or`: the selective
 * comparisons an index serves. A comparison with a constant (`status: 'sent'`)
 * narrows rows the scope key already found, a negation scans anyway, and a
 * dotted field is a JSON path a plain index does not serve.
 */
export function indexedFields(condition: Condition | undefined): string[] {
  if (condition === undefined) {
    return [];
  }
  switch (condition.op) {
    case "and":
    case "or":
      return condition.conditions.flatMap(indexedFields);
    case "memberOf":
      return plainField(condition.field);
    case "eq":
    case "in":
      return isConditionRef(condition.value) ||
        isConditionClock(condition.value)
        ? plainField(condition.field)
        : [];
    // A range against the clock: the index the `clock.after` window scans.
    case "gt":
    case "gte":
    case "lt":
    case "lte":
      return isConditionClock(condition.value)
        ? plainField(condition.field)
        : [];
    case "sqlFunction":
      return condition.set === undefined
        ? []
        : plainField(condition.set.column);
    case "not":
    case "opaque":
    case "related":
    case "ne":
    case "contains":
    case "notIn":
    case "isNull":
    case "liveSession":
      return [];
    default: {
      const exhaustive: never = condition;
      return exhaustive;
    }
  }
}

function plainField(field: string): string[] {
  return field.includes(".") ? [] : [field];
}

function normalizeWhere(where: string | undefined): string {
  return where === undefined
    ? ""
    : where.trim().replaceAll(/\s+/gu, " ").toLowerCase();
}

function uniqueColumns(columns: readonly string[]): readonly string[] {
  const out: string[] = [];
  for (const column of columns) {
    if (!out.includes(column)) {
      out.push(column);
    }
  }
  return out;
}

function targetKey(target: IndexTarget): string {
  return [
    target.table,
    target.columns.join(","),
    (target.include ?? []).join(","),
    normalizeWhere(target.where),
  ].join("\u0000");
}

/**
 * Existing index metadata for one table: ordered key columns plus optional
 * `include` columns and partial `where` predicate.
 */
export type TableIndexFact = {
  readonly columns: readonly string[];
  readonly include?: readonly string[];
  readonly where?: string;
};

function toIndexFact(
  entry: readonly string[] | TableIndexFact,
): TableIndexFact {
  return "columns" in entry ? entry : { columns: entry };
}

/**
 * Whether `existing` serves `target`: its ordered key columns lead with
 * `target.columns`, its `where` predicate matches `target.where`, and its key
 * plus `include` columns hold every column in `target.include`.
 */
export function indexCoversTarget(
  existing: TableIndexFact,
  target: IndexTarget,
): boolean {
  if (
    existing.columns.length < target.columns.length ||
    !target.columns.every((column, at) => existing.columns[at] === column)
  ) {
    return false;
  }
  if (normalizeWhere(existing.where) !== normalizeWhere(target.where)) {
    return false;
  }
  if (target.include === undefined || target.include.length === 0) {
    return true;
  }
  const available = new Set([...existing.columns, ...(existing.include ?? [])]);
  return target.include.every((column) => available.has(column));
}

/**
 * Every index the generated SQL reads through: the row columns policies filter
 * on (scope keys and selective condition fields), and the membership tables'
 * user column, followed by the scope column the helpers select.
 */
export function indexTargets(
  ctx: RlsSqlContext,
  rowColumns: readonly { readonly table: string; readonly column: string }[],
): readonly IndexTarget[] {
  const targets = new Map<string, IndexTarget>();
  const add = (
    table: string,
    columns: readonly string[],
    shape: Pick<IndexTarget, "include" | "where"> = {},
  ): void => {
    const dedupedColumns = uniqueColumns(columns);
    const dedupedInclude =
      shape.include === undefined
        ? undefined
        : uniqueColumns(
            shape.include.filter((column) => !dedupedColumns.includes(column)),
          );
    const target: IndexTarget = {
      table: qualifySqlTable(table),
      columns: dedupedColumns,
      ...(dedupedInclude === undefined || dedupedInclude.length === 0
        ? {}
        : { include: dedupedInclude }),
      ...(shape.where === undefined ? {} : { where: shape.where }),
    };
    targets.set(targetKey(target), target);
  };
  for (const { table, column } of rowColumns) {
    add(table, [column]);
  }
  // Each hop's helper filters its parent on `column`.
  for (const via of Object.values(ctx.vias ?? {})) {
    for (const hop of via.hops) {
      add(hop.table, [hop.column]);
    }
  }
  for (const scope of ctx.scopes) {
    const mapped = scopeTable(ctx, scope.name);
    if (mapped !== undefined) {
      const { disabledAt, role } = mapped.table;
      add(mapped.table.table, [mapped.table.user, mapped.column], {
        // The helpers read live memberships only, and select the role they hold.
        ...(typeof role === "string" ? { include: [role] } : {}),
        ...(disabledAt === undefined
          ? {}
          : { where: `${quoteIdent(disabledAt)} is null` }),
      });
    }
  }
  if (ctx.hookTeams !== undefined) {
    const { disabledAt, table, team, user } = ctx.hookTeams;
    add(
      table,
      [user, team],
      disabledAt === undefined
        ? {}
        : { where: `${quoteIdent(disabledAt)} is null` },
    );
  }
  for (const source of [...(ctx.sources ?? []), ...(ctx.memberSources ?? [])]) {
    const users = source.sql.userThrough;
    if (users !== undefined) {
      add(source.sql.table, [source.sql.user]);
      add(users.table, [users.key]);
      continue;
    }
    const stream = source.sql.stream;
    if (stream === undefined) {
      add(source.sql.table, [source.sql.user]);
      continue;
    }
    const keyColumns =
      "column" in stream.scope
        ? [source.sql.user, stream.scope.column, stream.id]
        : [source.sql.user, stream.id];
    add(source.sql.table, keyColumns, {
      ...(typeof stream.roles === "string" ? { include: [stream.roles] } : {}),
      ...(stream.disabledAt === undefined
        ? {}
        : { where: `${quoteIdent(stream.disabledAt)} is null` }),
    });
  }
  const unique = [...targets.values()];
  const minimal = unique.filter(
    (candidate, index) =>
      !unique.some(
        (other, otherIndex) =>
          otherIndex !== index &&
          other.table === candidate.table &&
          indexCoversTarget(other, candidate),
      ),
  );
  return minimal.toSorted((a, b) => {
    const left = targetKey(a);
    const right = targetKey(b);
    return left < right ? -1 : left > right ? 1 : 0;
  });
}

/** A stable index name under Postgres' identifier limit. */
export function indexName(target: IndexTarget): string {
  const bare = target.table.slice(target.table.lastIndexOf(".") + 1);
  const shape = `${target.where === undefined ? "" : "_live"}${target.include === undefined ? "" : "_cov"}`;
  const name = `permdock_${bare}_${target.columns.join("_")}${shape}_idx`;
  if (Buffer.byteLength(name) <= MAX_IDENT) {
    return name;
  }
  const hash = createHash("sha256").update(name).digest("hex").slice(0, 8);
  return `permdock_${hash}_idx`;
}

/**
 * `create index if not exists` for every target, one per line: equality columns
 * first, then `include` and the partial predicate when the target has them.
 */
export function indexesSql(targets: readonly IndexTarget[]): string {
  return targets
    .map((target) => {
      const include =
        target.include === undefined
          ? ""
          : ` include (${target.include.map(quoteIdent).join(", ")})`;
      const where = target.where === undefined ? "" : ` where ${target.where}`;
      return `create index if not exists ${quoteIdent(indexName(target))} on ${quoteTable(target.table)} (${target.columns.map(quoteIdent).join(", ")})${include}${where};`;
    })
    .join("\n");
}

/**
 * What a database holds for the target tables: each table's columns and its
 * indexes' key columns (plus optional included columns and predicates).
 */
export type TableIndexFacts = {
  readonly columns: Readonly<Record<string, readonly string[]>>;
  /**
   * Key columns (or full `TableIndexFact`) of each index in order, cut at the
   * first expression.
   */
  readonly indexes: Readonly<
    Record<string, readonly (readonly string[] | TableIndexFact)[]>
  >;
};

/**
 * Drops the targets a database already serves or cannot hold: a target on a
 * table or column the database lacks (with a warning), and one an existing
 * index serves (matching ordered key prefix, `where` predicate and `include`
 * columns).
 */
export function pruneIndexTargets(
  targets: readonly IndexTarget[],
  facts: TableIndexFacts,
): {
  readonly targets: readonly IndexTarget[];
  readonly warnings: readonly string[];
} {
  const warnings: string[] = [];
  const kept = targets.filter((target) => {
    const columns = facts.columns[target.table];
    if (columns === undefined) {
      warnings.push(
        `no index suggested on ${target.table}: the database has no such table`,
      );
      return false;
    }
    const needed = [...target.columns, ...(target.include ?? [])];
    const absent = needed.filter((column) => !columns.includes(column));
    if (absent.length > 0) {
      warnings.push(
        `no index suggested on ${target.table} (${target.columns.join(", ")}): the table has no column ${absent.join(", ")}`,
      );
      return false;
    }
    return !(facts.indexes[target.table] ?? []).some((index) =>
      indexCoversTarget(toIndexFact(index), target),
    );
  });
  return { targets: kept, warnings };
}
