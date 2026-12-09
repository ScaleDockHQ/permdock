import { allow, definePolicy, role } from "permdock";

import { permissions } from "./permissions.ts";

const { item } = permissions;

export const policy = definePolicy(permissions, {
  roles: [
    role("admin", [allow([item.read, item.update])], { on: "tenant" }),
    role("editor", [allow(item.update, { where: { locked: false } })], {
      on: "tenant",
    }),
  ],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
