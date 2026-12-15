import { describe, expect, it } from "vitest";

import { defineSeeds } from "../../src/core/seeds.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { testContext } from "../../src/testing/test-context.ts";

const permissions = definePermissions({
  doc: resource({
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
  roles: [
    role("viewer", [allow(permissions.doc.read)], { on: "tenant" }),
    role(
      "editor",
      [allow(permissions.doc.read), allow(permissions.doc.update)],
      { on: "tenant" },
    ),
  ],
});

const seeds = defineSeeds(policy, {
  defaults: { roles: [] },
  fixtures: {
    users: { ada: { id: "user-ada" }, bob: { id: "user-bob" } },
    tenants: { acme: { id: "org-1" }, beta: { id: "org-2" } },
    memberships: [
      { user: "ada", tenant: "acme", roles: ["editor"] },
      { user: "bob", tenant: "acme", roles: ["viewer"] },
    ],
    customRoles: [],
    rows: {},
  },
});

const row = { orgId: "org-1" };

describe(testContext, () => {
  it("answers from the memberships of the seeds", async () => {
    const context = testContext(policy, { seeds });
    const ada = await context.as("ada", { tenant: "org-1" });
    const bob = await context.as("bob", { tenant: "org-1" });
    expect(ada.can(permissions.doc.update, row)).toBe(true);
    expect(bob.can(permissions.doc.read, row)).toBe(true);
    expect(bob.can(permissions.doc.update, row)).toBe(false);
  });

  it("denies a tenant the user holds no membership in", async () => {
    const ada = await testContext(policy, { seeds }).as("ada", {
      tenant: "org-2",
    });
    expect(ada.can(permissions.doc.read, { orgId: "org-2" })).toBe(false);
  });

  it("takes the memberships of an explicit user", async () => {
    const eve = await testContext(policy).as(
      {
        id: "eve",
        memberships: [{ scope: "tenant", id: "org-1", roles: ["viewer"] }],
      },
      { tenant: "org-1" },
    );
    expect(eve.can(permissions.doc.read, row)).toBe(true);
    expect(eve.can(permissions.doc.update, row)).toBe(false);
  });

  it("denies without a subject", async () => {
    const anonymous = await testContext(policy, { seeds }).anonymous();
    expect(anonymous.can(permissions.doc.read, row)).toBe(false);
  });
});
