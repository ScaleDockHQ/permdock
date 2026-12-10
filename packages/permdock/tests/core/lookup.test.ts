import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Principal } from "../../src/core/subject.ts";

import { allow } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { annotationsFor, resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { reasonOf } from "../fixtures/decisions.ts";

const Customer = z.object({
  id: z.string(),
  orgId: z.string(),
  name: z.string(),
  email: z.string(),
});

const permissions = definePermissions({
  customer: resource(Customer, {
    id: "id",
    actions: ["read", "lookup", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const { customer } = permissions;

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role(
      "planner",
      [allow(customer.lookup, { fields: ["id", "orgId", "name"] })],
      { on: "tenant" },
    ),
    role("finance", [allow(customer.read)], { on: "tenant" }),
    role("picker", [allow(customer.lookup)], { on: customer }),
  ],
  subject: (user: Principal | null) => user,
});

const row = { id: "c1", orgId: "o1", name: "Ada", email: "ada@example.com" };

const planner: Principal = {
  id: "u1",
  tenant: "o1",
  roles: [],
  memberships: [{ scope: "tenant", id: "o1", roles: ["planner"] }],
};

describe("lookup action", () => {
  it("is read-only, as read and list are", () => {
    expect(annotationsFor(customer.lookup).readOnlyHint).toBe(true);
    expect(annotationsFor(customer.update).readOnlyHint).toBe(false);
  });

  it("grants a lookup without granting the read, and the reverse", () => {
    const lookup = getPermDockSync(policy, planner);
    expect(lookup.decide(customer.lookup, row).outcome).toBe("granted");
    expect(lookup.decide(customer.read, row).outcome).toBe("denied");

    const finance = getPermDockSync(policy, {
      ...planner,
      memberships: [{ scope: "tenant", id: "o1", roles: ["finance"] }],
    });
    expect(finance.decide(customer.read, row).outcome).toBe("granted");
    expect(finance.decide(customer.lookup, row).outcome).toBe("denied");
  });

  it("shows only the fields the lookup grant lists", () => {
    const permdock = getPermDockSync(policy, planner);
    expect(permdock.pick(customer.lookup, row)).toStrictEqual({
      id: "c1",
      orgId: "o1",
      name: "Ada",
    });
    expect(permdock.can(customer.lookup, row, { field: "name" })).toBe(true);
    expect(permdock.can(customer.lookup, row, { field: "email" })).toBe(false);
  });

  it("reaches a contact without a for list, because it only reads", () => {
    const contact: Principal = {
      id: "c_1",
      kind: "contact",
      roles: [],
      memberships: [
        { on: { resource: "customer", id: "c1" }, roles: ["picker"] },
      ],
    };
    const permdock = getPermDockSync(policy, contact);
    expect(permdock.decide(customer.lookup, row).outcome).toBe("granted");
    expect(reasonOf(permdock.decide(customer.update, row))).not.toBe("granted");
  });
});
