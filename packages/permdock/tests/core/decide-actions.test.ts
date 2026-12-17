import { describe, expect, it } from "vitest";

import type { DecisionEvent, Subject } from "../../src/index.ts";

import {
  allow,
  decideActions,
  definePermissions,
  definePolicy,
  deny,
  fromSnapshot,
  getPermDock,
  limits,
  memoryLimitStore,
  memoryRelationSource,
  relation,
  resource,
  role,
  snapshotFor,
} from "../../src/index.ts";

type Asset = {
  readonly id: string;
  readonly tenantId: string;
  readonly status: "draft" | "active" | "archived";
  readonly amount: number;
};

const permissions = definePermissions({
  asset: resource<Asset>({
    actions: ["read", "update", "publish", "delete"],
    relations: {
      tenant: { field: "tenantId", memberOf: "tenant" },
      custodian: { edge: "asset_custodians" },
    },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "tenantId" } },
  subject: (subject: Subject) => subject,
  roles: [
    role("viewer", [allow(permissions.asset.read)], { on: "tenant" }),
    role(
      "editor",
      [
        allow(permissions.asset.read),
        allow(permissions.asset.update, {
          where: { status: { ne: "archived" } },
          limit: { count: 1, per: 3600 },
        }),
        allow(permissions.asset.publish, { approval: { by: ["viewer"] } }),
        deny(permissions.asset.publish, { where: { status: "archived" } }),
      ],
      { on: "tenant" },
    ),
  ],
  grants: [
    allow(permissions.asset.delete, {
      to: relation(permissions.asset, "custodian"),
    }),
  ],
});

const rows: readonly Asset[] = [
  { id: "a1", tenantId: "t1", status: "draft", amount: 100 },
  { id: "a2", tenantId: "t1", status: "archived", amount: 500 },
];

describe(decideActions, () => {
  it("decides granted, approval-required and denied with reasons per row and leaf", async () => {
    const events: DecisionEvent[] = [];
    const relations = memoryRelationSource(permissions, {
      tables: { asset_custodians: [{ asset_id: "a1", user_id: "u1" }] },
    });
    const permdock = await getPermDock(
      policy,
      {
        principal: {
          id: "u1",
          kind: "user",
          tenant: "t1",
          memberships: [{ scope: "tenant", id: "t1", roles: ["editor"] }],
        },
        context: {},
      },
      { relations, limits: limits(memoryLimitStore()) },
    );
    permdock.on("decision", (event) => {
      events.push(event);
    });

    const results = await decideActions(permdock, permissions.asset, rows);

    expect(results).toHaveLength(2);
    const byKey = (index: number) =>
      Object.fromEntries(
        (results[index]?.actions ?? []).map((entry) => [
          entry.permission.key,
          { outcome: entry.outcome, reason: entry.reason },
        ]),
      );

    expect(byKey(0)).toStrictEqual({
      "asset.read": { outcome: "granted", reason: undefined },
      "asset.update": { outcome: "granted", reason: undefined },
      "asset.publish": { outcome: "approval-required", reason: undefined },
      "asset.delete": { outcome: "granted", reason: undefined },
    });
    expect(byKey(1)).toStrictEqual({
      "asset.read": { outcome: "granted", reason: undefined },
      "asset.update": { outcome: "denied", reason: "condition" },
      "asset.publish": { outcome: "denied", reason: "deny" },
      "asset.delete": { outcome: "denied", reason: "condition" },
    });

    // Emits one simulate event and consumes no limit.
    expect(events).toHaveLength(1);
    expect(events[0]?.call).toBe("simulate");
    expect(permdock.can(permissions.asset.update, rows[0])).toBe(true);
  });

  it("accepts a named list of leaves and deduplicates by key", async () => {
    const permdock = await getPermDock(policy, {
      principal: {
        id: "u1",
        kind: "user",
        tenant: "t1",
        memberships: [{ scope: "tenant", id: "t1", roles: ["editor"] }],
      },
      context: {},
    });

    const rowMenu = [
      permissions.asset.update,
      permissions.asset.publish,
      permissions.asset.update,
    ];
    const results = await decideActions(permdock, rowMenu, [rows[0]]);

    expect(
      results[0]?.actions.map((item) => item.permission.key),
    ).toStrictEqual(["asset.update", "asset.publish"]);
  });

  it("works on a client snapshot instance", async () => {
    const subject: Subject = {
      principal: {
        id: "u1",
        kind: "user",
        tenant: "t1",
        memberships: [{ scope: "tenant", id: "t1", roles: ["editor"] }],
      },
      context: {},
    };
    const client = fromSnapshot(snapshotFor(policy, subject));

    const results = await decideActions(
      client,
      [permissions.asset.read, permissions.asset.publish],
      [rows[0]],
    );

    expect(results[0]?.actions.map((item) => item.outcome)).toStrictEqual([
      "granted",
      "approval-required",
    ]);
  });
});
