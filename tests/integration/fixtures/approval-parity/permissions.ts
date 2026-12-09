import { definePermissions, resource } from "permdock";

const approvable = resource({
  id: "id",
  actions: ["approve"],
  relations: { org: { field: "orgId", memberOf: "tenant" } },
  levels: { all: {} },
});

/**
 * One resource per approval a decider decides, so the decider's `permission` is
 * a reference from the catalog and a cover lists its key: `timeOff.approve`,
 * `expense.approve` and `timeTracking.approve`.
 */
export const permissions = definePermissions({
  timeOff: approvable,
  expense: approvable,
  timeTracking: approvable,
});
