import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { SupabasePostgres } from "./support/supabase-postgres.ts";

import { asUser, startBrowserWorlds } from "./support/browser-worlds.ts";
import { withoutContainers } from "./support/postgres-17.ts";

const WORLD = "00000000-0000-4000-8000-0000000000b1";
const OTHER_WORLD = "00000000-0000-4000-8000-0000000000b2";
const PEOPLE = {
  owner: "00000000-0000-4000-8000-0000000000a1",
  player: "00000000-0000-4000-8000-0000000000a2",
  outsider: "00000000-0000-4000-8000-0000000000a3",
} as const;
type Who = keyof typeof PEOPLE;

const TOPIC = `world:${WORLD}:harbour:down`;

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
  const { owner } = started();
  await owner.query("delete from app.world_seats");
  if (seated) {
    await owner.query(
      `insert into app.world_seats (world_id, map, user_id, live_until)
       values ($1, 'harbour', $2, now() + interval '1 minute')`,
      [WORLD, PEOPLE[who]],
    );
  }
  try {
    const rows = await asUser(
      started(),
      PEOPLE[who],
      what === "join"
        ? "select 1 from realtime.messages"
        : `insert into realtime.messages (topic, extension) values ('${topic}', 'broadcast') returning 1`,
      topic,
    );
    return rows.length > 0;
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "42501") {
      return false;
    }
    throw error;
  }
}

describe.skipIf(withoutContainers())("better-supabase topics", () => {
  beforeAll(async () => {
    db = await startBrowserWorlds(Object.values(PEOPLE));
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
    await expect(
      asUser(
        started(),
        PEOPLE.outsider,
        `select public.take_seat('${WORLD}', 'harbour')`,
      ),
    ).rejects.toMatchObject({ code: "42501" });
  });
});
