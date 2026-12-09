const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const DATE = /^\d{4}-\d{2}-\d{2}$/u;
const DATE_TIME =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u;

/**
 * A value for a column that differs from `value` and fits the same column type,
 * so an update changes the column and only the column. `undefined` when the
 * type cannot be told from the value (null, objects, arrays): the caller names
 * a value itself.
 */
function changedValue(value: unknown): unknown {
  if (typeof value === "number") {
    return value + 1;
  }
  if (typeof value === "boolean") {
    return !value;
  }
  if (typeof value !== "string") {
    return undefined;
  }
  if (UUID.test(value)) {
    return `${value.slice(0, -1)}${value.endsWith("0") ? "1" : "0"}`;
  }
  // Day 01 or 02 exists in every month, and so does second 01 or 02.
  if (DATE.test(value)) {
    return value.replace(/\d\d$/u, (day) => (day === "01" ? "02" : "01"));
  }
  if (DATE_TIME.test(value)) {
    return value.replace(
      /(T\d\d:\d\d:)(\d\d)/u,
      (_, head: string, second: string) =>
        `${head}${second === "01" ? "02" : "01"}`,
    );
  }
  return `${value}~`;
}

/** The columns of `row` an update can try, with the value to write. */
export function writableColumns(
  row: Readonly<Record<string, unknown>>,
  skip: ReadonlySet<string>,
  given: Readonly<Record<string, unknown>> = {},
): readonly { readonly column: string; readonly value: unknown }[] {
  return Object.keys(row)
    .filter((column) => !skip.has(column))
    .flatMap((column) => {
      const value = Object.hasOwn(given, column)
        ? given[column]
        : changedValue(row[column]);
      return value === undefined ? [] : [{ column, value }];
    });
}
