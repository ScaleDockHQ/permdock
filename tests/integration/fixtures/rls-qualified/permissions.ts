import { definePermissions, resource } from "permdock";

export const permissions = definePermissions({
  item: resource({
    id: "id",
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
    qualifier: { field: "objectType" },
  }),
});
