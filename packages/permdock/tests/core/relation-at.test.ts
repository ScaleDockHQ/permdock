import { describe, expect, it } from "vitest";
import { z } from "zod";

import { allow, deny } from "../../src/core/grant-builders.ts";
import { authenticated, relation } from "../../src/core/grantee.ts";
import { memoryRelationSource } from "../../src/core/memory-relations.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { rowInstant } from "../../src/core/relation-walk.ts";

const Asset = z.object({ id: z.string(), ownerId: z.string().nullable() });
const WorkOrder = z.object({
  id: z.string(),
  assetId: z.string(),
  createdAt: z.string().nullable(),
});

const permissions = definePermissions({
  asset: resource(Asset, {
    actions: ["read"],
    relations: {
      owner: {
        edge: "asset_owners",
        startsAt: "starts_at",
        expiresAt: "ends_at",
      },
      keeper: { principal: "ownerId" },
      viewer: { edge: "asset_viewers" },
    },
  }),
  workOrder: resource(WorkOrder, {
    actions: ["read", "update"],
    links: { asset: { field: "assetId", resource: "asset" } },
  }),
});

const policy = definePolicy(permissions, {
  grants: [
    allow(permissions.workOrder.read, {
      to: relation(permissions.asset, "owner", {
        through: ["asset"],
        at: "createdAt",
      }),
    }),
    allow(permissions.workOrder.update, {
      to: relation(permissions.asset, "owner", { through: ["asset"] }),
    }),
  ],
  subject: (input: { readonly id: string }) => ({ id: input.id }),
});

// Anna owned the tractor through 2024; Ben has owned it since.
const relations = memoryRelationSource(permissions, {
  tables: {
    asset_owners: [
      {
        asset_id: "tractor",
        user_id: "anna",
        starts_at: "2024-01-01T00:00:00Z",
        ends_at: "2025-01-01T00:00:00Z",
      },
      {
        asset_id: "tractor",
        user_id: "ben",
        starts_at: "2025-01-01T00:00:00Z",
        ends_at: null,
      },
    ],
  },
});

const orders = [
  { id: "before", assetId: "tractor", createdAt: "2023-06-01T00:00:00Z" },
  { id: "anna-era", assetId: "tractor", createdAt: "2024-06-01T00:00:00Z" },
  { id: "handover", assetId: "tractor", createdAt: "2025-01-01T00:00:00Z" },
  { id: "ben-era", assetId: "tractor", createdAt: "2025-06-01 10:00:00+00" },
  { id: "undated", assetId: "tractor", createdAt: null },
];

function readable(id: string): readonly string[] {
  const permdock = getPermDockSync(policy, { id }, { relations });
  return orders
    .filter((row) => permdock.can(permissions.workOrder.read, row))
    .map((row) => row.id);
}

describe("relation(..., { at })", () => {
  it("counts an edge only when its window covered the row's instant", () => {
    expect(readable("anna")).toStrictEqual(["anna-era"]);
    expect(readable("ben")).toStrictEqual(["handover", "ben-era"]);
    expect(readable("carl")).toStrictEqual([]);
  });

  it("keeps the decision's clock for grants without at", () => {
    const anna = getPermDockSync(policy, { id: "anna" }, { relations });
    const ben = getPermDockSync(policy, { id: "ben" }, { relations });
    const row = orders[1];
    expect(anna.can(permissions.workOrder.update, row)).toBe(false);
    expect(ben.can(permissions.workOrder.update, row)).toBe(true);
  });

  it("is decided on the server, so where() marks it partial", () => {
    const ben = getPermDockSync(policy, { id: "ben" }, { relations });
    expect(ben.where(permissions.workOrder.read).partial).toBe(true);
  });

  it("reads Date, Temporal-style and ISO instants, and refuses numbers", () => {
    expect(rowInstant(new Date(Date.UTC(2025, 0, 1)))).toBe(1_735_689_600);
    expect(rowInstant({ epochMilliseconds: 1_735_689_600_000 })).toBe(
      1_735_689_600,
    );
    expect(rowInstant("2025-01-01")).toBe(1_735_689_600);
    expect(rowInstant(1_735_689_600)).toBeUndefined();
    expect(rowInstant("soon")).toBeUndefined();
    expect(rowInstant(new Date("x"))).toBeUndefined();
  });
});

describe("relation(..., { at }) declarations", () => {
  it("needs through and a safe field name", () => {
    expect(() =>
      relation(permissions.asset, "owner", { at: "createdAt" }),
    ).toThrow(/at needs through/u);
    expect(() =>
      relation(permissions.asset, "owner", {
        through: ["asset"],
        at: "__proto__",
      }),
    ).toThrow(/forbidden/u);
  });

  it("refuses a deny and a relation without a window", () => {
    expect(() =>
      definePolicy(permissions, {
        grants: [
          deny(permissions.workOrder.read, {
            to: relation(permissions.asset, "owner", {
              through: ["asset"],
              at: "createdAt",
            }),
          }),
        ],
        subject: () => null,
      }),
    ).toThrow(/at is for allows/u);
    expect(() =>
      definePolicy(permissions, {
        grants: [
          allow(permissions.workOrder.read, {
            to: relation(permissions.asset, "viewer", {
              through: ["asset"],
              at: "createdAt",
            }),
          }),
        ],
        subject: () => null,
      }),
    ).toThrow(/at needs a window on asset/u);
  });

  it("refuses at on an approver relation", () => {
    expect(() =>
      definePolicy(permissions, {
        grants: [
          allow(permissions.workOrder.read, {
            to: authenticated(),
            approval: {
              by: relation(permissions.asset, "owner", {
                through: ["asset"],
                at: "createdAt",
              }),
            },
          }),
        ],
        subject: () => null,
      }),
    ).toThrow(/approver relation 'owner' sets at/u);
  });
});
