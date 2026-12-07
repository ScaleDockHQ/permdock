/**
 * The shape `supabase gen types typescript` writes: one key per schema, each
 * with its `Tables`, every table with its `Row`. Only `Tables` is read.
 */
export type RlsDatabase = Readonly<
  Record<
    string,
    { readonly Tables: Readonly<Record<string, { readonly Row: object }>> }
  >
>;

/** Any database: every `schema.table` and every column is a string. */
export type UntypedDatabase = Record<
  string,
  { Tables: Record<string, { Row: Record<string, unknown> }> }
>;

type SchemaOf<DB> = {
  [S in keyof DB & string]: DB[S] extends { readonly Tables: object }
    ? S
    : never;
}[keyof DB & string];

type TablesOf<DB, S extends string> = S extends keyof DB
  ? DB[S] extends { readonly Tables: infer T }
    ? T
    : never
  : never;

/**
 * `DB`, or `UntypedDatabase` when no database type reached it: `unknown`, or
 * `never` when a builder made inline in a preset call infers from its context.
 */
type Known<DB> = [DB] extends [never]
  ? UntypedDatabase
  : unknown extends DB
    ? UntypedDatabase
    : DB;

type TableNameOf<DB> = {
  [S in SchemaOf<DB>]: `${S}.${keyof TablesOf<DB, S> & string}`;
}[SchemaOf<DB>];

/** A schema-qualified table of `DB`, such as `public.invoices`. */
export type RlsTableName<DB> = TableNameOf<Known<DB>>;

type RowOf<DB, T extends string> = T extends `${infer S}.${infer N}`
  ? N extends keyof TablesOf<DB, S>
    ? TablesOf<DB, S>[N] extends { readonly Row: infer R }
      ? R
      : never
    : never
  : never;

/** The `Row` type of a schema-qualified table of `DB`. */
export type RlsRowOf<DB, T extends string> = RowOf<Known<DB>, T>;

/** A column of a row type. */
export type RlsColumn<Row> = keyof Row & string;

/** The values a literal comparison takes: a column's type without `null`. */
export type RlsValue<V> = unknown extends V
  ? string | number | boolean
  : Extract<NonNullable<V>, string | number | boolean>;

/** The SQL commands a policy names; `all` is `for all`. */
export type RlsCommand = "select" | "insert" | "update" | "delete" | "all";
