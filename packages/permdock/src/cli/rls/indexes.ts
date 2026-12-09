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
    const target: IndexTarget = {
      table: qualifySqlTable(table),
      columns,
      ...(shape.include === undefined ? {} : { include: shape.include }),
      ...(shape.where === undefined ? {} : { where: shape.where }),
    };
    targets.set(`${target.table}\u0000${columns[0] ?? ""}`, target);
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
  for (const source of [...(ctx.sources ?? []), ...(ctx.memberSources ?? [])]) {
    add(source.sql.table, [source.sql.user]);
    const users = source.sql.userThrough;
    if (users !== undefined) {
      add(users.table, [users.key]);
    }
  }
  return [...targets.values()].toSorted((a, b) =>
    `${a.table}.${a.columns.join(",")}` < `${b.table}.${b.columns.join(",")}`
      ? -1
      : 1,
  );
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
 * indexes' key columns.
 */
export type TableIndexFacts = {
  readonly columns: Readonly<Record<string, readonly string[]>>;
  /**
   * Key columns of each non-partial index in order, cut at the first
   * expression.
   */
  readonly indexes: Readonly<Record<string, readonly (readonly string[])[]>>;
};

/**
 * Every live column of the tables in `$1` (`schema.table`), as `target` and
 * `name`.
 */
/**
 * Drops the targets a database already serves or cannot hold: a target on a
 * table or column the database lacks (with a warning), and one an existing
 * index leads with (its key columns start with the target's).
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
    const absent = target.columns.filter((column) => !columns.includes(column));
    if (absent.length > 0) {
      warnings.push(
        `no index suggested on ${target.table} (${target.columns.join(", ")}): the table has no column ${absent.join(", ")}`,
      );
      return false;
    }
    return !(facts.indexes[target.table] ?? []).some((index) =>
      target.columns.every((column, at) => index[at] === column),
    );
  });
  return { targets: kept, warnings };
}
