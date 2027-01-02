import type { Principal } from "permdock";

import {
  allow,
  authenticated,
  definePolicy,
  principal,
  role,
  sqlFunction,
} from "permdock";

import { permissions } from "./permissions.ts";

const { world, lesson, progress } = permissions;

/** A player writes down their own finished missions, in a world they play in. */
const finish = allow(progress.create, { check: { user_id: principal.id } });

/**
 * Build-time only: the browser gets the manifest `scripts/manifest.ts` writes,
 * and the database gets the SQL `permdock generate` writes.
 */
export const policy = definePolicy(permissions, {
  scopes: { world: { key: "world_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role("owner", [allow(world), finish], {
      on: "world",
      min: 1,
      assigns: ["helper", "player"],
    }),
    role(
      "helper",
      [allow([world.play, world.update, world.invite, world.kick]), finish],
      { on: "world", assigns: ["player"] },
    ),
    role("player", [allow(world.play), finish], { on: "world" }),
    role(
      "teacher",
      [
        allow(permissions.class.read),
        allow([lesson.read, lesson.create, lesson.update]),
      ],
      { on: permissions.class },
    ),
  ],
  grants: [
    allow(progress.read, {
      to: authenticated(),
      where: { user_id: principal.id },
    }),
    // Both functions read class_pupils, which no column of these rows leads to. The empty twin
    // answers no outside the database, where nobody can look the pupils up.
    allow(progress.read, {
      to: authenticated(),
      where: sqlFunction("app.my_pupil_ids", {
        args: [],
        set: { column: "user_id" },
        twin: { user_id: { in: [] } },
      }),
    }),
    allow(lesson.read, {
      to: authenticated(),
      where: sqlFunction("app.my_class_ids", {
        args: [],
        set: { column: "class_id" },
        twin: { class_id: { in: [] } },
      }),
    }),
  ],
});
