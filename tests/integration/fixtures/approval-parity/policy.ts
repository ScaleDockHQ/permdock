import { allow, definePolicy, role } from "permdock";

import { permissions } from "./permissions.ts";

const { timeOff, expense, timeTracking } = permissions;

export const policy = definePolicy(permissions, {
  roles: [
    role(
      "admin",
      [allow([timeOff.approve, expense.approve, timeTracking.approve])],
      { on: "tenant" },
    ),
  ],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
