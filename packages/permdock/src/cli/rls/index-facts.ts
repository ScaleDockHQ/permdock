import type { SqlConnect } from "../pg.ts";
import type { TableIndexFacts } from "./indexes.ts";

import { connectPgPool } from "../pg.ts";

// The database read of the index facts, apart from `indexes.ts`, so the
// in-memory generator (`permdock/cli/rls-sql`) does not load the pg peer's chunk.

export const COLUMNS_SQL = `select n.nspname || '.' || c.relname as target, a.attname as name
from pg_attribute a
join pg_class c on c.oid = a.attrelid
join pg_namespace n on n.oid = c.relnamespace
where a.attnum > 0 and not a.attisdropped
  and n.nspname || '.' || c.relname = any($1::text[])`;

export const INDEX_COLUMNS_SQL = `select n.nspname || '.' || c.relname as target,
  array(
    select a.attname::text
    from unnest(i.indkey) with ordinality k(attnum, ord)
    left join pg_attribute a on a.attrelid = i.indrelid and a.attnum = k.attnum and k.attnum > 0
    where k.ord <= i.indnkeyatts
    order by k.ord
  ) as columns
from pg_index i
join pg_class c on c.oid = i.indrelid
join pg_namespace n on n.oid = c.relnamespace
where i.indpred is null and n.nspname || '.' || c.relname = any($1::text[])`;

function strings(value: unknown): readonly (string | null)[] {
  return Array.isArray(value)
    ? value.map((item) => (typeof item === "string" ? item : null))
    : [];
}

/** Reads the columns and index key columns of `tables` (`schema.table`). */
export async function readTableIndexFacts(
  db: string,
  tables: readonly string[],
  connect: SqlConnect = (url) =>
    connectPgPool(url, "permdock generate --only rls --db-url-stdin"),
): Promise<TableIndexFacts> {
  const client = await connect(db);
  try {
    const [columns, indexes] = await Promise.all([
      client.query(COLUMNS_SQL, [[...tables]]),
      client.query(INDEX_COLUMNS_SQL, [[...tables]]),
    ]);
    const byTable: Record<string, string[]> = {};
    for (const row of columns.rows) {
      (byTable[String(row["target"])] ??= []).push(String(row["name"]));
    }
    const keys: Record<string, (readonly string[])[]> = {};
    for (const row of indexes.rows) {
      const list = strings(row["columns"]);
      const end = list.indexOf(null);
      // SAFETY: the slice ends before the first null, so every item is a string.
      const lead = (end === -1 ? list : list.slice(0, end)) as string[];
      if (lead.length > 0) {
        (keys[String(row["target"])] ??= []).push(lead);
      }
    }
    return { columns: byTable, indexes: keys };
  } finally {
    await client.end();
  }
}
