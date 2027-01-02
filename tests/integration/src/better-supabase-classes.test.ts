import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import type { SupabasePostgres } from "./support/supabase-postgres.ts";

import { asUser, startBrowserWorlds } from "./support/browser-worlds.ts";
import { withoutContainers } from "./support/postgres-17.ts";

const id = (tail: string): string =>
  `00000000-0000-4000-8000-0000000000${tail}`;

/** Tess teaches 1a, is a pupil in no class and owns a world of her own. */
const TESS = id("a1");
/** Tom teaches 1b. */
const TOM = id("a2");
/** Pia and Pim are pupils in 1a, Quinn in 1b. */
const PIA = id("a3");
const PIM = id("a4");
const QUINN = id("a5");
/** Olga owns the world the pupils play in and has no class. */
const OLGA = id("a6");

const HARBOUR = id("b1");
const TESS_WORLD = id("b2");
const CLASS_A = id("c1");
const CLASS_B = id("c2");

let db: SupabasePostgres | undefined;

function started(): SupabasePostgres {
  if (db === undefined) {
    throw new Error("PermDock: supabase/postgres was not started");
  }
  return db;
}

/** Whose results `user` reads. */
async function reads(user: string): Promise<string[]> {
  const rows = await asUser<{ user_id: string }>(
    started(),
    user,
    "select distinct user_id from public.mission_results order by user_id",
  );
  return rows.map((row) => row.user_id);
}

const handIn = async (
  user: string,
  mission: string,
  world = HARBOUR,
  owner = user,
): Promise<unknown> =>
  asUser(
    started(),
    user,
    `insert into public.mission_results (world_id, user_id, mission) values ('${world}', '${owner}', '${mission}')`,
  );

describe.skipIf(withoutContainers())("a teacher, pupils and a lesson", () => {
  beforeAll(async () => {
    db = await startBrowserWorlds([TESS, TOM, PIA, PIM, QUINN, OLGA]);
  }, 240_000);

  afterAll(async () => {
    await db?.stop();
  });

  beforeEach(async () => {
    await started().owner.query(`
      truncate public.worlds, public.classes cascade;
      insert into public.worlds (id, name) values ('${HARBOUR}', 'Harbour'), ('${TESS_WORLD}', 'Tess');
      insert into public.world_members (world_id, user_id, role) values
        ('${HARBOUR}', '${OLGA}', 'owner'), ('${HARBOUR}', '${PIA}', 'player'),
        ('${HARBOUR}', '${PIM}', 'player'), ('${HARBOUR}', '${QUINN}', 'player'),
        ('${TESS_WORLD}', '${TESS}', 'owner');
      insert into public.classes (id, name) values ('${CLASS_A}', '1a'), ('${CLASS_B}', '1b');
      insert into public.class_teachers (class_id, user_id) values ('${CLASS_A}', '${TESS}'), ('${CLASS_B}', '${TOM}');
      insert into public.class_pupils (class_id, user_id) values
        ('${CLASS_A}', '${PIA}'), ('${CLASS_A}', '${PIM}'), ('${CLASS_B}', '${QUINN}');
      insert into public.mission_results (world_id, user_id, mission) values
        ('${HARBOUR}', '${PIA}', 'first'), ('${HARBOUR}', '${PIM}', 'first'),
        ('${HARBOUR}', '${QUINN}', 'first'), ('${HARBOUR}', '${OLGA}', 'first');
      insert into public.lessons (class_id, title, missions, is_open) values
        ('${CLASS_A}', 'Bridges', array['bridge', 'tower'], true), ('${CLASS_B}', 'Later', array['mill'], false);
    `);
  });

  it("lets a pupil read their own progress and no classmate's", async () => {
    expect(await reads(PIA)).toStrictEqual([PIA]);
    expect(await reads(PIM)).toStrictEqual([PIM]);
  });

  it("lets a teacher read the pupils of their own class only", async () => {
    expect(await reads(TESS)).toStrictEqual([PIA, PIM]);
    expect(await reads(TOM)).toStrictEqual([QUINN]);
  });

  it("gives the world's owner no progress of its players", async () => {
    expect(await reads(OLGA)).toStrictEqual([OLGA]);
  });

  it("ends the teacher's view and the lesson when a pupil leaves", async () => {
    await started().owner.query(
      "delete from public.class_pupils where user_id = $1",
      [PIA],
    );
    expect(await reads(TESS)).toStrictEqual([PIM]);
    expect(await reads(PIA)).toStrictEqual([PIA]);
    await expect(handIn(PIA, "elsewhere")).resolves.toStrictEqual([]);
  });

  it("refuses a pupil's mission outside the open lesson", async () => {
    await expect(handIn(PIA, "bridge")).resolves.toStrictEqual([]);
    await expect(handIn(PIA, "elsewhere")).rejects.toMatchObject({
      code: "42501",
    });
    // No open lesson in 1b, and Olga is no pupil.
    await expect(handIn(QUINN, "elsewhere")).resolves.toStrictEqual([]);
    await expect(handIn(OLGA, "elsewhere")).resolves.toStrictEqual([]);
  });

  it("gives no mission through a lesson: the world still decides", async () => {
    await expect(handIn(PIA, "bridge", TESS_WORLD)).rejects.toMatchObject({
      code: "42501",
    });
    await expect(handIn(PIA, "bridge", HARBOUR, PIM)).rejects.toMatchObject({
      code: "42501",
    });
  });

  it("keeps a teacher out of the world and a class out of her own world", async () => {
    await expect(handIn(TESS, "bridge")).rejects.toMatchObject({
      code: "42501",
    });
    await expect(handIn(TESS, "elsewhere", TESS_WORLD)).resolves.toStrictEqual(
      [],
    );
    expect(
      await asUser(started(), TESS, "select name from public.worlds"),
    ).toStrictEqual([{ name: "Tess" }]);
  });

  it("lets a teacher write lessons for their own class, and a pupil read them", async () => {
    const add = async (user: string, classId: string): Promise<unknown> =>
      asUser(
        started(),
        user,
        `insert into public.lessons (class_id, title, missions) values ('${classId}', 'New', array['mill'])`,
      );
    await expect(add(TESS, CLASS_A)).resolves.toStrictEqual([]);
    await expect(add(TESS, CLASS_B)).rejects.toMatchObject({ code: "42501" });
    await expect(add(PIA, CLASS_A)).rejects.toMatchObject({ code: "42501" });
    const titles = "select title from public.lessons";
    expect(await asUser(started(), PIA, titles)).toStrictEqual([
      { title: "Bridges" },
    ]);
    expect(await asUser(started(), OLGA, titles)).toStrictEqual([]);
  });

  it("lets nobody add a pupil from a browser", async () => {
    await expect(
      asUser(
        started(),
        TESS,
        `insert into public.class_pupils (class_id, user_id) values ('${CLASS_A}', '${OLGA}')`,
      ),
    ).rejects.toMatchObject({ code: "42501" });
  });
});
