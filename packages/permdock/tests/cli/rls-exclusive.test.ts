import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { ownershipRules, ownershipSql } from "../../src/cli/rls/ownership.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  till: resource({
    actions: ["read", "count"],
    relations: { branch: { field: "branchId", memberOf: "branch" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { branch: { key: "branchId" } },
  subject: () => null,
  roles: [
    role("cashier", [allow(permissions.till.read)], {
      on: "branch",
      exclusiveWith: ["till_auditor"],
    }),
    role("till_auditor", [allow(permissions.till.count)], { on: "branch" }),
  ],
});

const scopes = scopeList(policy.scopes);
const ownership = ownershipRules(policy, scopes);
const base: RlsSqlContext = {
  dialect: "supabase",
  tenantClaim: "tenant_id",
  scopes,
  gucPrefix: "app",
  actions: { read: "none", count: "none" },
  authorize: "database",
  memberships: {
    scopes: {
      branch: {
        table: "branch_members",
        user: "user_id",
        role: "role",
        columns: { branch: "branch_id" },
      },
    },
  },
  ...(ownership === undefined ? {} : { ownership }),
};

describe("exclusiveWith as assignment triggers", () => {
  it("collects one sorted pair whichever role declares it", () => {
    expect(ownership?.exclusive).toStrictEqual([
      { a: "cashier", b: "till_auditor", scope: "branch" },
    ]);
  });

  it("writes a deferred trigger that raises conflicting-role", () => {
    const sql = ownershipSql(base);
    expect(sql).toContain("permdock_exclusive_branch");
    expect(sql).toContain("hint = 'conflicting-role'");
    expect(sql).toContain("deferrable initially deferred");
  });

  it("leaves it out with rls.ownershipTriggers off for the scope", () => {
    const sql = ownershipSql({ ...base, skipOwnershipTriggers: ["branch"] });
    expect(sql).not.toContain("permdock_exclusive_branch");
    expect(sql).toContain("exclusiveWith");
  });
});
