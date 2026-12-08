import type { SchemaTables } from "./schema-tables.ts";

/** A column a policy filters on that the bound table does not have. */
export type MissingPolicyColumn = {
  readonly resource: string;
  readonly table: string;
  readonly column: string;
  /** The snake_case column the table has instead, when it has one. */
  readonly snake: string | undefined;
};

/** `organizationId` to `organization_id`. */
export function snakeColumn(name: string): string {
  return name.replaceAll(/([a-z0-9])([A-Z])/gu, "$1_$2").toLowerCase();
}

function unquoted(name: string): string {
  return name.replaceAll('"', "");
}

/** `doc` and `public.doc` as `public.doc`, with quotes removed. */
export function qualifiedTable(table: string): string {
  const bare = unquoted(table);
  return bare.includes(".") ? bare : `public.${bare}`;
}

/**
 * The row columns whose table `columnsOf` knows and which that table lacks. A
 * table `columnsOf` does not know is skipped: its schema lives elsewhere.
 */
export function missingPolicyColumns(
  rowColumns: readonly {
    readonly resource: string;
    readonly table: string;
    readonly column: string;
  }[],
  columnsOf: (table: string) => ReadonlySet<string> | undefined,
): readonly MissingPolicyColumn[] {
  return rowColumns.flatMap(({ resource, table, column }) => {
    const columns = columnsOf(table);
    if (columns === undefined || columns.has(column)) {
      return [];
    }
    const snake = snakeColumn(column);
    return [
      {
        resource,
        table,
        column,
        snake: snake !== column && columns.has(snake) ? snake : undefined,
      },
    ];
  });
}

/** `columnsOf` for the tables the schema files create. */
export function schemaColumnsOf(
  tables: SchemaTables,
): (table: string) => ReadonlySet<string> | undefined {
  return (table) => {
    const columns = tables.get(qualifiedTable(table));
    return columns === undefined ? undefined : new Set(columns.keys());
  };
}

/** What is missing: the field's column, and the snake_case column the table has. */
export function missingColumnFact(missing: MissingPolicyColumn): string {
  const base = `resource ${missing.resource} filters on column ${missing.column}, which ${qualifiedTable(missing.table)} does not have`;
  return missing.snake === undefined
    ? base
    : `${base} but has ${missing.snake}`;
}

/** One line per missing column, naming the snake_case column when there is one. */
export function missingColumnText(missing: MissingPolicyColumn): string {
  return missing.snake === undefined
    ? missingColumnFact(missing)
    : `${missingColumnFact(missing)}; policies use a field name as the column name, so name the resource field ${missing.snake}`;
}
