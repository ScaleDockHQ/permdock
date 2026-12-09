import { describe, expect, it } from "vitest";

import {
  allow,
  deny,
  definePermissions,
  definePolicy,
  getPermDockSync,
  memoryRelationSource,
  relation,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  bill: resource({
    actions: ["approve", "pay"],
    relations: {
      org: { field: "orgId", memberOf: "tenant" },
      approver: { principal: "approvedBy" },
    },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role(
      "treasurer",
      [
        allow(permissions.bill.pay),
        deny(permissions.bill.pay, {
          to: relation(permissions.bill, "approver"),
        }),
      ],
      { on: "tenant" },
    ),
  ],
  subject: () => null,
});

const rows = { bill: [{ id: "b1", orgId: "o1", approvedBy: "ann" }] };

function treasurer(id: string) {
  return getPermDockSync(
    policy,
    {
      principal: {
        id,
        tenant: "o1",
        roles: [],
        memberships: [{ scope: "tenant", id: "o1", roles: ["treasurer"] }],
      },
      context: {},
    },
    { relations: memoryRelationSource(permissions, { rows }) },
  );
}

describe("recipe: the approver of step one cannot pay", () => {
  it("denies the person the row names as approver, and lets another treasurer pay", () => {
    const row = { id: "b1", orgId: "o1", approvedBy: "ann" };
    expect(treasurer("ann").can(permissions.bill.pay, row)).toBe(false);
    expect(treasurer("bea").can(permissions.bill.pay, row)).toBe(true);
  });
});
