import { readdirSync, readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { SupabasePostgres } from "./support/supabase-postgres.ts";

import { withoutContainers } from "./support/postgres-17.ts";
import { startSupabasePostgres } from "./support/supabase-postgres.ts";

const MIGRATIONS = new URL(
  "../../../apps/examples/vite-better-supabase/supabase/migrations/",
  import.meta.url,
);
const WORLD = "00000000-0000-4000-8000-0000000000b1";
const OTHER_WORLD = "00000000-0000-4000-8000-0000000000b2";
const PEOPLE = {
  owner: "00000000-0000-4000-8000-0000000000a1",
  player: "00000000-0000-4000-8000-0000000000a2",
  outsider: "00000000-0000-4000-8000-0000000000a3",
} as const;
type Who = keyof typeof PEOPLE;

const TOPIC = `world:${WORLD}:harbour:down`;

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

let db: SupabasePostgres | undefined;

function started(): SupabasePostgres {
  if (db === undefined) {
    throw new Error("PermDock: supabase/postgres was not started");
  }
  return db;
}

/**
 * Whether `who` may join or send on `topic`, asked as the Realtime service
 * asks: a read or an insert on `realtime.messages` under the user's claims.
 */
async function may(
  who: Who,
  what: "join" | "send",
  topic: string,
  seated: boolean,
): Promise<boolean> {
  const { owner, tester } = started();
  await owner.query("delete from app.world_seats");
  if (seated) {
    await owner.query(
      `insert into app.world_seats (world_id, map, user_id, live_until)
       values ($1, 'harbour', $2, now() + interval '1 minute')`,
      [WORLD, PEOPLE[who]],
    );
  }
  await tester.query("begin");
  try {
    await tester.query("set local role authenticated");
    await tester.query(
      "select set_config('request.jwt.claims', $1, true), set_config('realtime.topic', $2, true)",
      [JSON.stringify({ sub: PEOPLE[who], role: "authenticated" }), topic],
    );
    if (what === "join") {
      const { rows } = await tester.query("select 1 from realtime.messages");
      return rows.length > 0;
    }
    await tester.query(
      "insert into realtime.messages (topic, extension) values ($1, 'broadcast')",
      [topic],
    );
    return true;
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "42501") {
      return false;
    }
    throw error;
  } finally {
    await tester.query("rollback");
  }
}

describe.skipIf(withoutContainers())("better-supabase topics", () => {
  beforeAll(async () => {
    db = await startSupabasePostgres();
    await db.superuser.query(REALTIME);
    for (const file of readdirSync(MIGRATIONS).toSorted()) {
      await db.owner.query(readFileSync(new URL(file, MIGRATIONS), "utf8"));
    }
    await db.superuser.query(
      "insert into auth.users (id, email) select id::uuid, id || '@example.test' from unnest($1::text[]) as t(id)",
      [Object.values(PEOPLE)],
    );
    await db.owner.query(`
      insert into public.worlds (id, name) values ('${WORLD}', 'Harbour'), ('${OTHER_WORLD}', 'Island');
      insert into public.world_members (world_id, user_id, role) values
        ('${WORLD}', '${PEOPLE.owner}', 'owner'), ('${WORLD}', '${PEOPLE.player}', 'player'),
        ('${OTHER_WORLD}', '${PEOPLE.outsider}', 'owner');
    `);
  }, 240_000);

  afterAll(async () => {
    await db?.stop();
  });

  it.each([
    { who: "owner", seated: true, join: true, send: true },
    { who: "owner", seated: false, join: false, send: false },
    { who: "player", seated: true, join: true, send: false },
    { who: "player", seated: false, join: false, send: false },
    { who: "outsider", seated: true, join: false, send: false },
    { who: "outsider", seated: false, join: false, send: false },
  ] as const)(
    "$who with a seat: $seated joins: $join, sends: $send",
    async ({ who, seated, join, send }) => {
      expect({
        join: await may(who, "join", TOPIC, seated),
        send: await may(who, "send", TOPIC, seated),
      }).toStrictEqual({ join, send });
    },
  );

  it("takes no seat on one map for another, and refuses a malformed world", async () => {
    expect(await may("owner", "join", `world:${WORLD}:island:down`, true)).toBe(
      false,
    );
    expect(await may("owner", "join", "world:nowhere:harbour:down", true)).toBe(
      false,
    );
  });

  it("leaves another topic to its own policy", async () => {
    const own = `authz:${PEOPLE.player}`;
    expect(await may("player", "join", own, false)).toBe(true);
    expect(await may("owner", "join", own, false)).toBe(false);
  });

  it("refuses a seat in a world the caller is no member of", async () => {
    const { tester } = started();
    await tester.query("begin");
    try {
      await tester.query("set local role authenticated");
      await tester.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify({ sub: PEOPLE.outsider, role: "authenticated" }),
      ]);
      await expect(
        tester.query("select public.take_seat($1, 'harbour')", [WORLD]),
      ).rejects.toMatchObject({ code: "42501" });
    } finally {
      await tester.query("rollback");
    }
  });
});
