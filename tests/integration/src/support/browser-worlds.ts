import { readdirSync, readFileSync } from "node:fs";

import type { SupabasePostgres } from "./supabase-postgres.ts";

import { startSupabasePostgres } from "./supabase-postgres.ts";

const MIGRATIONS = new URL(
  "../../../../apps/examples/vite-better-supabase/supabase/migrations/",
  import.meta.url,
);

/** What the Realtime service's migrations add, owned by `supabase_admin`. */
const REALTIME = `
create table realtime.messages (
  id uuid primary key default gen_random_uuid(),
  topic text not null,
  extension text not null,
  payload jsonb,
  event text,
  private boolean default false
);
create function realtime.topic() returns text language sql stable as $$
  select nullif(current_setting('realtime.topic', true), '')::text
$$;
create function realtime.send(payload jsonb, event text, topic text, private boolean default true)
returns void language sql as $$ select $$;
alter table realtime.messages enable row level security;
grant usage on schema realtime to authenticated, postgres;
grant select, insert on realtime.messages to authenticated;
insert into realtime.messages (topic, extension) values ('any', 'broadcast');
`;

/**
 * `supabase/postgres` with the migrations of
 * `apps/examples/vite-better-supabase` and one `auth.users` row per id.
 */
export async function startBrowserWorlds(
  users: readonly string[],
): Promise<SupabasePostgres> {
  const db = await startSupabasePostgres();
  await db.superuser.query(REALTIME);
  for (const file of readdirSync(MIGRATIONS).toSorted()) {
    await db.owner.query(readFileSync(new URL(file, MIGRATIONS), "utf8"));
  }
  await db.superuser.query(
    "insert into auth.users (id, email) select id::uuid, id || '@example.test' from unnest($1::text[]) as t(id)",
    [users],
  );
  return db;
}

/** Runs `sql` as `authenticated` for `sub`, then rolls back. */
export async function asUser<T extends Record<string, unknown>>(
  db: SupabasePostgres,
  sub: string,
  sql: string,
  topic = "",
): Promise<T[]> {
  const { tester } = db;
  await tester.query("begin");
  try {
    await tester.query("set local role authenticated");
    await tester.query(
      "select set_config('request.jwt.claims', $1, true), set_config('realtime.topic', $2, true)",
      [JSON.stringify({ sub, role: "authenticated" }), topic],
    );
    const { rows } = await tester.query<T>(sql);
    return rows;
  } finally {
    await tester.query("rollback");
  }
}
