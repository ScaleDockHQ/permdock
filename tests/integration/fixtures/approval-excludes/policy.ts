import type { Principal } from "permdock";

import {
  allow,
  definePermissions,
  definePolicy,
  holder,
  relation,
  resource,
  role,
} from "permdock";
import { z } from "zod";

/**
 * Bills: the person who entered a bill never approves its payment, even when a
 * colleague asked for the approval.
 */
export const permissions = definePermissions({
  bill: resource(
    z.object({ id: z.string(), org_id: z.string(), entered_by: z.string() }),
    {
      id: "id",
      actions: ["read", "pay", "approve"],
      relations: {
        org: { field: "org_id", memberOf: "org" },
        preparer: { principal: "entered_by" },
      },
    },
  ),
});

export const policy = definePolicy(permissions, {
  scopes: { org: { key: "org_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role(
      "clerk",
      [
        allow(permissions.bill.pay, {
          approval: {
            by: holder(permissions.bill.approve),
            excludes: [relation(permissions.bill, "preparer")],
          },
        }),
      ],
      { on: "org" },
    ),
    role("controller", [allow(permissions.bill.approve)], { on: "org" }),
  ],
});
