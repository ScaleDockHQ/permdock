import type { Principal } from "permdock";

import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";
import { z } from "zod";

/**
 * Till counts: the cashier takes the money and a till auditor counts it, so one
 * person never holds both in one branch.
 */
export const permissions = definePermissions({
  till: resource(z.object({ id: z.string(), branch_id: z.string() }), {
    id: "id",
    actions: ["read", "count"],
    relations: { branch: { field: "branch_id", memberOf: "branch" } },
  }),
});

export const policy = definePolicy(permissions, {
  scopes: { branch: { key: "branch_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role("cashier", [allow(permissions.till.read)], {
      on: "branch",
      exclusiveWith: ["till_auditor"],
    }),
    role("till_auditor", [allow(permissions.till.count)], { on: "branch" }),
  ],
});
