import { definePermissions, resource } from "permdock";

/**
 * A world is the tenant, and the five things a member may do in one. Field
 * names are column names of the table each resource compiles to.
 */
export const permissions = definePermissions({
  world: resource({
    id: "id",
    actions: ["play", "update", "invite", "kick", "delete"],
    relations: { self: { field: "id", memberOf: "world" } },
  }),
  /**
   * A class stands beside the worlds: its teacher holds no role in a pupil's
   * world.
   */
  class: resource({ id: "id", actions: ["read"] }),
  lesson: resource({
    id: "id",
    actions: ["read", "create", "update"],
    parent: { field: "class_id", resource: "class" },
  }),
  progress: resource({
    id: "id",
    actions: ["read", "create"],
    relations: { world: { field: "world_id", memberOf: "world" } },
  }),
});
