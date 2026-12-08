import { describe } from "vitest";

import { defineSeeds } from "../../src/core/seeds.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { testCustomRoleSource } from "../../src/testing/conformance/identity.ts";
import { memoryPostgrestSources } from "../../src/testing/memory-postgrest.ts";

const permissions = definePermissions({
  doc: resource({
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
  roles: [role("admin", [allow(permissions.doc.read)], { on: "tenant" })],
});

const seeds = defineSeeds(policy, {
  defaults: { roles: [] },
  fixtures: {
    users: {},
    tenants: { acme: { id: "org-1" }, beta: { id: "org-2" } },
    memberships: [],
    customRoles: [
      { tenant: "acme", key: "clerk", grants: [permissions.doc.read] },
      { tenant: "beta", key: "editor", grants: [permissions.doc.update] },
    ],
    rows: {},
  },
});

describe("memoryPostgrestSources customRoles conformance", () => {
  testCustomRoleSource(memoryPostgrestSources(seeds).customRoles, {
    tenant: "org-1",
    tenants: ["org-2"],
    declared: ["admin"],
    policy,
    every: ["clerk"],
  });
});
