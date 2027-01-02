import { definePermissions, resource } from "permdock";

/**
 * A world is the tenant, and the five things a member may do in one. Field
 * names are column names of `public.worlds`, which row security compiles to.
 */
export const permissions = definePermissions({
  world: resource({
    id: "id",
    actions: ["play", "update", "invite", "kick", "delete"],
    relations: { self: { field: "id", memberOf: "world" } },
  }),
});
