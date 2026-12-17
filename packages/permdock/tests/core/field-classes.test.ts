import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { markHiddenFields as aiMarkHiddenFields } from "../../src/ai-sdk/index.ts";
import { pd169, pd170 } from "../../src/cli/doctor/field-classes.ts";
import {
  fieldViews,
  fieldViewsSql,
  publicViewsSql,
} from "../../src/cli/rls/fields.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  anyone,
  definePermissions,
  definePolicy,
  defineRoles,
  getPermDock,
  readable,
  resource,
  role,
} from "../../src/index.ts";
import { markHiddenFields as workflowMarkHiddenFields } from "../../src/workflow/index.ts";

const assetSchema = z.object({
  id: z.string(),
  name: z.string(),
  category: z.string(),
  purchasePrice: z.number(),
  bookValue: z.number(),
});

const permissions = definePermissions({
  asset: resource(assetSchema, {
    ...readable({ actions: { readCost: { reveals: ["cost"] } } }),
    fieldClasses: { cost: ["purchasePrice", "bookValue"] },
    publicFields: ["name", "category"],
  }),
});

const roles = defineRoles({ viewer: {}, finance: {} });

const subjectOf = (u: {
  readonly id: string;
  readonly roles: readonly string[];
}) => ({ id: u.id, roles: u.roles });

const policy = definePolicy(permissions, {
  subject: subjectOf,
  roles: [
    role(roles.viewer, [allow(permissions.asset.read)]),
    role(roles.finance, [
      allow(permissions.asset.read),
      allow(permissions.asset.readCost),
    ]),
  ],
});

describe("fieldClasses, reveals, publicFields, and markHiddenFields", () => {
  it("hides classed fields from callers without a revealing leaf and reveals them to callers with one", async () => {
    const row = {
      id: "a1",
      name: "Excavator",
      category: "heavy",
      purchasePrice: 50_000,
      bookValue: 32_000,
    };

    const viewer = await getPermDock(policy, { id: "u1", roles: ["viewer"] });
    expect(viewer.can(permissions.asset.read, row, { field: "name" })).toBe(
      true,
    );
    expect(
      viewer.can(permissions.asset.read, row, { field: "purchasePrice" }),
    ).toBe(false);
    expect(
      viewer.decide(permissions.asset.read, row, { field: "purchasePrice" }),
    ).toMatchObject({
      outcome: "denied",
      denials: [{ role: null, reason: "no-grant" }],
    });
    expect(viewer.pick(permissions.asset.read, row)).toStrictEqual({
      id: "a1",
      name: "Excavator",
      category: "heavy",
    });

    const finance = await getPermDock(policy, { id: "u2", roles: ["finance"] });
    expect(
      finance.can(permissions.asset.read, row, { field: "purchasePrice" }),
    ).toBe(true);
    expect(finance.pick(permissions.asset.read, row)).toStrictEqual(row);
  });

  it("rejects an action that reveals an undeclared field class", () => {
    expect(() =>
      definePermissions({
        item: resource({
          ...readable({ actions: { readSecret: { reveals: ["secret"] } } }),
        }),
      }),
    ).toThrow(/does not declare in fieldClasses/u);
  });

  it("re-exports markHiddenFields from permdock/ai-sdk and permdock/workflow", async () => {
    const viewer = await getPermDock(policy, { id: "u1", roles: ["viewer"] });
    const row = {
      id: "a1",
      name: "Crane",
      category: "heavy",
      purchasePrice: 90_000,
      bookValue: 60_000,
    };
    expect(
      aiMarkHiddenFields(viewer, permissions.asset.read, row),
    ).toStrictEqual(
      workflowMarkHiddenFields(viewer, permissions.asset.read, row),
    );
  });

  it("generates masked field views and <table>_public in RLS SQL", () => {
    const ctx: RlsSqlContext = {
      dialect: "supabase",
      authorize: "database",
      scopes: scopeList(policy.scopes),
      tenantClaim: "tenant_id",
      gucPrefix: "app",
      schema: "permdock",
      actions: { readCost: "none" },
    };
    const warnings: string[] = [];
    const compiled = compileGrants(policy, ctx, undefined, warnings, false);
    const views = fieldViews(
      policy,
      ctx,
      compiled.branches,
      {
        revokeColumns: false,
        mask: false,
        actionBranches: compiled.actionBranches,
      },
      warnings,
    );
    const viewsSql = fieldViewsSql(views);
    const pubSql = publicViewsSql(policy, undefined);
    expect(viewsSql).toContain('"public"."asset_visible"');
    expect(viewsSql).toContain("asset.readCost");
    expect(viewsSql).toContain('"purchasePrice"');
    expect(viewsSql).toContain('"bookValue"');
    expect(pubSql).toContain('"public"."asset_public"');
    expect(pubSql).toContain('select "name", "category"');
    expect(pubSql).toContain(
      'grant select on "public"."asset_public" to anon, authenticated;',
    );
  });

  it("reports PD169 for anonymous read grants on resources without publicFields", async () => {
    const anonPerms = definePermissions({ listing: resource(readable()) });
    const anonPolicy = definePolicy(anonPerms, {
      subject: subjectOf,
      grants: [allow(anonPerms.listing.read, { to: anyone() })],
    });
    const findings = await pd169({
      cwd: process.cwd(),
      config: { policy: "policy.ts" },
      policy: () => Promise.resolve(anonPolicy),
    });
    expect(findings.map((f) => f.code)).toStrictEqual(["PD169"]);
  });

  it("reports PD170 when a classed field is listed in publicFields or an anonymous grant", async () => {
    const leakyPerms = definePermissions({
      asset: resource({
        ...readable({ actions: { readCost: { reveals: ["cost"] } } }),
        fieldClasses: { cost: ["purchasePrice"] },
        publicFields: ["name", "purchasePrice"],
      }),
    });
    const leakyPolicy = definePolicy(leakyPerms, {
      subject: subjectOf,
      grants: [
        allow(leakyPerms.asset.read, {
          to: anyone(),
          fields: ["name", "purchasePrice"],
        }),
      ],
    });
    const findings = await pd170({
      cwd: process.cwd(),
      config: { policy: "policy.ts" },
      policy: () => Promise.resolve(leakyPolicy),
    });
    expect(findings.map((f) => f.code)).toStrictEqual(["PD170", "PD170"]);
  });
});
