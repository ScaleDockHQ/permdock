import { allow, anyone, breakGlass, definePolicy, deny, role } from "permdock";

import { permissions } from "./permissions.ts";

export const policy = definePolicy(permissions, {
  scopes: { org: { key: "org_id" } },
  roles: [
    role(
      "nurse",
      [allow(permissions.care_plan.read, { purpose: ["treatment"] })],
      { on: "org" },
    ),
    role(
      "clerk",
      [allow(permissions.care_plan.read, { purpose: ["billing"] })],
      { on: "org" },
    ),
    role("officer", [allow(permissions.care_plan.audit)], { on: "org" }),
  ],
  grants: [
    deny(permissions.care_plan.read, {
      to: anyone(),
      where: { restricted: { eq: true } },
      name: "restricted-record",
    }),
    breakGlass(permissions.care_plan.read, {
      overrides: ["restricted-record"],
      requires: { purpose: ["emergency"], reason: true },
      maxDuration: 3600,
    }),
  ],
  subject: (user: { readonly id: string } | null) => user,
});
