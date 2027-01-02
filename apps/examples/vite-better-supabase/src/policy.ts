import type { Principal } from "permdock";

import { allow, definePolicy, role } from "permdock";

import { permissions } from "./permissions.ts";

const { world } = permissions;

/**
 * Build-time only: the browser gets the manifest `scripts/manifest.ts` writes,
 * and the database gets the SQL `permdock generate` writes.
 */
export const policy = definePolicy(permissions, {
  scopes: { world: { key: "world_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role("owner", [allow(world)], {
      on: "world",
      min: 1,
      assigns: ["helper", "player"],
    }),
    role(
      "helper",
      [allow([world.play, world.update, world.invite, world.kick])],
      { on: "world", assigns: ["player"] },
    ),
    role("player", [allow(world.play)], { on: "world" }),
  ],
});
