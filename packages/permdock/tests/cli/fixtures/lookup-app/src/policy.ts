import { allow, definePolicy, deny, role } from "permdock";

import { permissions } from "./permissions.ts";

const { customer } = permissions;

export const policy = definePolicy(permissions, {
  roles: [
    // A planner picks a customer for a task: key and name, never the finance columns.
    role(
      "planner",
      [
        allow(customer.lookup, { fields: ["id", "orgId", "name"] }),
        deny(customer.lookup, { where: { archived: true } }),
      ],
      { on: "tenant" },
    ),
    role("finance", [allow(customer.read)], { on: "tenant" }),
  ],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
