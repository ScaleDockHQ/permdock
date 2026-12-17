import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { Principal } from "../../src/index.ts";

import { resolvePlans, tenantsWithPlanSql } from "../../src/cli/rls/plans.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePlans,
  definePolicy,
  defineRoles,
  getPermDock,
  plan,
  resource,
  role,
} from "../../src/index.ts";
import { junctionMembershipSource } from "../../src/supabase/sources.ts";

const permissions = definePermissions({
  rental: resource({
    actions: ["read"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
});

const plans = definePlans({
  "pack.stable": {},
  "module.rentals": { default: true, excludedBy: ["pack.stable"] },
});

const roles = defineRoles({
  staff: { on: "organization" },
  contact: { on: "customer" },
});

const policy = definePolicy(
  { permissions, roles, plans },
  {
    scopes: {
      organization: { key: "organizationId" },
      customer: { key: "customerId", within: "organization" },
    },
    subject: (user: Principal) => user,
    roles: [role(roles.staff, []), role(roles.contact, [])],
    grants: [
      allow(permissions.rental.read, {
        to: [roles.staff, plan(plans["module.rentals"])],
      }),
    ],
  },
);

describe("default plans, excludedBy, and membership source plans", () => {
  it("grants a default plan unless an excludedBy plan is active, and honours it in grantedKeySets", async () => {
    const permdock = await getPermDock(policy, {
      principal: {
        id: "u1",
        kind: "user",
        tenant: "org-1",
        memberships: [
          { scope: "organization", id: "org-1", roles: ["staff"] },
          {
            scope: "organization",
            id: "org-2",
            roles: ["staff"],
            plans: ["pack.stable"],
          },
        ],
      },
      context: {},
    });

    expect(
      permdock.can(permissions.rental.read, {
        id: "r1",
        organizationId: "org-1",
      }),
    ).toBe(true);
    expect(
      permdock
        .tenant("org-2")
        .can(permissions.rental.read, { id: "r2", organizationId: "org-2" }),
    ).toBe(false);

    const keySets = permdock.grantedKeySets();
    const org1Keys = keySets.sets[keySets.tenants["org-1"] ?? -1] ?? [];
    const org2Keys = keySets.sets[keySets.tenants["org-2"] ?? -1] ?? [];
    expect(org1Keys).toContain("rental.read");
    expect(org2Keys).not.toContain("rental.read");
  });

  it("loads per-tenant plans in junctionMembershipSource when plans option is set", async () => {
    const source = junctionMembershipSource({
      table: "public.organization_users",
      scope: "organization",
      id: "organization_id",
      roles: "role",
      plans: {
        table: "public.organization_modules",
        tenant: "organization_id",
        plan: "module",
        expiresAt: "expires_at",
      },
      query: (sql) => {
        if (sql.includes("organization_modules")) {
          return Promise.resolve([{ tenant_id: "org-2", plan: "pack.stable" }]);
        }
        return Promise.resolve([
          { scope: "organization", id: "org-1", roles: ["staff"] },
          { scope: "organization", id: "org-2", roles: ["staff"] },
        ]);
      },
    });

    const loaded = await source.membershipsFor({ id: "u1" }, {});
    expect(
      loaded.find((m) => "scope" in m && m.id === "org-1")?.plans,
    ).toBeUndefined();
    expect(
      loaded.find((m) => "scope" in m && m.id === "org-2")?.plans,
    ).toStrictEqual(["pack.stable"]);
  });

  it("compiles default plans and excludedBy into tenants_with_plan in database mode", () => {
    const resolved = resolvePlans(
      {
        table: "public.organization_modules",
        tenant: "organization_id",
        plan: "module",
        expiresAt: "expires_at",
      },
      policy,
    );
    const ctx: RlsSqlContext = {
      dialect: "supabase",
      authorize: "database",
      scopes: scopeList(policy.scopes),
      tenantClaim: "organization_id",
      gucPrefix: "app",
      ...(resolved === undefined ? {} : { plans: resolved }),
      memberships: {
        scopes: {
          organization: {
            table: "public.organization_users",
            user: "user_id",
            id: "organization_id",
            role: "role",
          },
        },
      },
    };

    const sql = tenantsWithPlanSql(ctx);
    expect(sql).toContain("p_plan = 'module.rentals'");
    expect(sql).toContain("not exists");
    expect(sql).toContain("'pack.stable'");
  });
});
