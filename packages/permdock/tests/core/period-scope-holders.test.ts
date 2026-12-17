import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/rls/context.ts";
import type { Subject } from "../../src/index.ts";

import { graphPlan, graphSql } from "../../src/cli/rls/graph.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  memoryRelationSource,
  relation,
  resource,
  role,
} from "../../src/index.ts";
import { testPeriodIsolation } from "../../src/testing/index.ts";

type WorkOrder = {
  readonly id: string;
  readonly organizationId: string;
  readonly assetId: string;
  readonly createdAt: string;
};

const permissions = definePermissions({
  asset: resource({
    actions: ["read"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
      owner: {
        edge: "asset_owners",
        subject: false,
        startsAt: "starts_at",
        expiresAt: "ends_at",
        groups: { scope: "customer", subject: "customer_id" },
      },
      renter: {
        edge: "asset_rentals",
        subject: false,
        startsAt: "starts_at",
        expiresAt: "ends_at",
        groups: { scope: "customer", subject: "customer_id" },
      },
      holder: { includes: ["owner", "renter"] },
    },
  }),
  workOrder: resource<WorkOrder>({
    actions: ["read"],
    links: { asset: { resource: "asset", field: "assetId" } },
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
});

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organizationId" },
    customer: { key: "customerId", within: "organization" },
  },
  subject: (subject: Subject) => subject,
  roles: [role("contact", [], { on: "customer", for: ["contact"] })],
  grants: [
    allow(permissions.workOrder.read, {
      to: relation(permissions.asset, "holder", {
        through: ["asset"],
        at: "createdAt",
      }),
    }),
  ],
});

describe("period scope holders and subject: false", () => {
  it("isolates two customer holders across consecutive periods with testPeriodIsolation", async () => {
    const relations = memoryRelationSource(permissions, {
      tables: {
        asset_owners: [
          {
            asset_id: "asset-1",
            customer_id: "cust-a",
            starts_at: "2026-01-01T00:00:00.000Z",
            ends_at: "2026-06-01T00:00:00.000Z",
          },
        ],
        asset_rentals: [
          {
            asset_id: "asset-1",
            customer_id: "cust-b",
            starts_at: "2026-06-01T00:00:00.000Z",
            ends_at: "2026-12-01T00:00:00.000Z",
          },
        ],
      },
    });

    const firstHolder: Subject = {
      principal: {
        id: "u-a",
        kind: "user",
        memberships: [
          {
            scope: "customer",
            id: "cust-a",
            within: { organization: "org-1" },
            roles: ["contact"],
            via: "contact",
          },
        ],
      },
      context: {},
    };
    const secondHolder: Subject = {
      principal: {
        id: "u-b",
        kind: "user",
        memberships: [
          {
            scope: "customer",
            id: "cust-b",
            within: { organization: "org-1" },
            roles: ["contact"],
            via: "contact",
          },
        ],
      },
      context: {},
    };

    const result = await testPeriodIsolation({
      policy,
      permission: permissions.workOrder.read,
      relations,
      first: {
        label: "customer A (owner)",
        subject: firstHolder,
        rows: [
          {
            id: "wo-1",
            organizationId: "org-1",
            assetId: "asset-1",
            createdAt: "2026-03-15T12:00:00.000Z",
          },
        ],
      },
      second: {
        label: "customer B (renter)",
        subject: secondHolder,
        rows: [
          {
            id: "wo-2",
            organizationId: "org-1",
            assetId: "asset-1",
            createdAt: "2026-08-01T12:00:00.000Z",
          },
        ],
      },
      outside: [
        {
          id: "wo-3",
          organizationId: "org-1",
          assetId: "asset-1",
          createdAt: "2026-12-15T00:00:00.000Z",
        },
      ],
    });

    expect(result).toStrictEqual({ checked: 6, passed: true });
  });

  it("compiles groups.scope to member_<scope>_ids() and omits direct user_id arm when subject is false", () => {
    const ctx: RlsSqlContext = {
      dialect: "supabase",
      scopes: scopeList(policy.scopes),
      tenantClaim: "organization_id",
      gucPrefix: "app",
    };
    const plan = graphPlan(policy);
    const sql = graphSql(ctx, plan, undefined);

    expect(sql).toContain("member_customer_ids()");
    expect(sql).toContain('"customer_id"');
    expect(sql).not.toContain('"user_id"');
  });

  it("rejects subject: false without groups", () => {
    expect(() =>
      definePermissions({
        asset: resource({
          actions: ["read"],
          relations: { bad: { edge: "asset_owners", subject: false } },
        }),
      }),
    ).toThrow("sets subject: false without groups");
  });
});
