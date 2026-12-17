import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { explainApprovalPolicy } from "../../src/approvals/index.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  getPermDock,
  memoryTenantSettingsSource,
  resource,
  role,
  tenant,
} from "../../src/index.ts";

const permissions = definePermissions({
  purchaseOrder: resource({
    actions: ["read", "update"],
    collection: ["create"],
    relations: { org: { field: "org_id", memberOf: "org" } },
  }),
});

const roles = defineRoles({ buyer: {}, finance: {} });

const policy = definePolicy(permissions, {
  scopes: { org: { key: "org_id" } },
  subject: (u: {
    readonly id: string;
    readonly tenant: string;
    readonly roles: readonly string[];
  }) => ({
    id: u.id,
    tenant: u.tenant,
    memberships: [{ scope: "org", id: u.tenant, roles: u.roles }],
  }),
  roles: [
    role(
      roles.buyer,
      [
        allow(permissions.purchaseOrder.update, {
          cap: {
            field: "amount",
            // SAFETY: tenant.settings proxy always returns a SubjectRef for any key.
            max: tenant.settings["purchaseLimit"] as NonNullable<
              (typeof tenant.settings)["purchaseLimit"]
            >,
            above: { by: roles.finance },
          },
        }),
      ],
      { on: "org" },
    ),
    role(roles.finance, [allow(permissions.purchaseOrder.read)], { on: "org" }),
  ],
});

describe("P7: tenant.settings cap.max, rls.approvals.grants, rls.settings, explainApprovalPolicy call", () => {
  it("evaluates tenant.settings.purchaseLimit in process and takes approval when unset", async () => {
    const settings = memoryTenantSettingsSource({
      "org-1": { purchaseLimit: 5000 },
    });

    const configured = await getPermDock(
      policy,
      { id: "u1", tenant: "org-1", roles: ["buyer"] },
      { tenantSettings: settings },
    );
    expect(
      configured.decide(permissions.purchaseOrder.update, {
        id: "po-1",
        org_id: "org-1",
        amount: 3000,
      }).outcome,
    ).toBe("granted");
    expect(
      configured.decide(permissions.purchaseOrder.update, {
        id: "po-1",
        org_id: "org-1",
        amount: 7500,
      }).outcome,
    ).toBe("approval-required");

    // Unset setting for org-2 takes the approval branch
    const unset = await getPermDock(
      policy,
      { id: "u2", tenant: "org-2", roles: ["buyer"] },
      { tenantSettings: settings },
    );
    expect(
      unset.decide(permissions.purchaseOrder.update, {
        id: "po-2",
        org_id: "org-2",
        amount: 100,
      }).outcome,
    ).toBe("approval-required");
  });

  it("compiles tenant.settings with rls.settings and approval grants with rls.approvals.grants", () => {
    const ctx: RlsSqlContext = {
      dialect: "supabase",
      authorize: "database",
      scopes: scopeList(policy.scopes),
      tenantClaim: "org_id",
      gucPrefix: "app",
      schema: "permdock",
      settings: {
        table: "public.tenant_settings",
        tenant: "org_id",
        key: "key",
        value: "value",
      },
      approvalGrants: { table: "permdock.approval_requests" },
    };
    const warnings: string[] = [];
    const compiled = compileGrants(policy, ctx, undefined, warnings, false);
    expect(
      warnings.filter((w) => w.includes("skipped approval")),
    ).toStrictEqual([]);
    const updateBranches = compiled.branches.filter(
      (b) => b.command === "update",
    );
    expect(updateBranches).toHaveLength(2);
    const checks = updateBranches.map((b) => b.check ?? "").join("\n");
    expect(checks).toContain('"public"."tenant_settings"');
    expect(checks).toContain("'purchaseLimit'");
    expect(checks).toContain("is not true");
    expect(checks).toContain('"permdock"."approval_requests"');
    expect(checks).toContain("a.status = 'approved'");
    expect(checks).toContain("a.consumed_at is null");
  });

  it("answers which band a proposed call falls in via explainApprovalPolicy", async () => {
    const within = await explainApprovalPolicy({
      policy,
      permission: permissions.purchaseOrder.update,
      tenant: "org-1",
      call: {
        data: { id: "po-1", org_id: "org-1", amount: 3000 },
        tenantSettings: { purchaseLimit: 5000 },
      },
    });
    expect(within.matchedBand).toBeNull();
    expect(within.bands[0]?.matched).toBe(false);

    const above = await explainApprovalPolicy({
      policy,
      permission: permissions.purchaseOrder.update,
      tenant: "org-1",
      call: {
        data: { id: "po-1", org_id: "org-1", amount: 8000 },
        tenantSettings: { purchaseLimit: 5000 },
      },
    });
    expect(above.matchedBand).toBe(0);
    expect(above.bands[0]?.matched).toBe(true);
  });
});
