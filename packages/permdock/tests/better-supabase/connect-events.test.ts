import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Principal, PrincipalSource } from "../../src/index.ts";

import {
  CONNECT_EVENT_ACTIONS,
  CONNECT_EVENT_OPERATIONS,
  connectEventAuthorizer,
  connectEventOperationMap,
} from "../../src/better-supabase/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";

const ORG_1 = "11111111-1111-4111-8111-111111111111";
const ORG_2 = "22222222-2222-4222-8222-222222222222";

const ConnectSubscription = z.object({
  id: z.string(),
  organization_id: z.string(),
  connector_id: z.string(),
});

const permissions = definePermissions({
  connectEvent: resource(ConnectSubscription, {
    id: "id",
    actions: ["unsubscribe"],
    collection: ["discover", "subscribe", "list", "reconcile"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

const fullMap = {
  discover: permissions.connectEvent.discover,
  subscribe: permissions.connectEvent.subscribe,
  list: permissions.connectEvent.list,
  reconcile: permissions.connectEvent.reconcile,
  unsubscribe: permissions.connectEvent.unsubscribe,
} as const;

const roles = defineRoles({
  viewer: { on: "organization" },
  operator: { on: "organization" },
  gated: { on: "organization" },
});

const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { organization: { key: "organization_id" } },
    // SAFETY: connectEventAuthorizer always passes a Principal or null.
    subject: (user: unknown) => user as never,
    roles: [
      role(roles.viewer, [allow(permissions.connectEvent.list)], {
        on: "organization",
      }),
      role(
        roles.operator,
        [
          allow(permissions.connectEvent.discover),
          allow(permissions.connectEvent.subscribe),
          allow(permissions.connectEvent.list),
          allow(permissions.connectEvent.reconcile),
          allow(permissions.connectEvent.unsubscribe),
        ],
        { on: "organization" },
      ),
      role(
        roles.gated,
        [
          allow(permissions.connectEvent.unsubscribe, {
            approval: { by: roles.operator },
          }),
        ],
        { on: "organization" },
      ),
    ],
  },
);

const principalIn = (
  id: string,
  roleName: string,
  tenantId = ORG_1,
): Principal => ({
  id,
  kind: "user",
  tenant: tenantId,
  memberships: [{ scope: "organization", id: tenantId, roles: [roleName] }],
});

describe("connectEventAuthorizer and Connect event permission mappings", () => {
  it("exports canonical actions and builds an operation map for all five lifecycle actions", () => {
    expect(CONNECT_EVENT_ACTIONS).toStrictEqual([
      "discover",
      "subscribe",
      "list",
      "reconcile",
      "unsubscribe",
    ]);

    const opMap = connectEventOperationMap(fullMap);
    expect(Object.keys(opMap)).toStrictEqual([
      CONNECT_EVENT_OPERATIONS.discover,
      CONNECT_EVENT_OPERATIONS.subscribe,
      CONNECT_EVENT_OPERATIONS.list,
      CONNECT_EVENT_OPERATIONS.reconcile,
      CONNECT_EVENT_OPERATIONS.unsubscribe,
    ]);
    expect(opMap["connect.events.subscribe"]).toStrictEqual({
      action: "subscribe",
      permission: permissions.connectEvent.subscribe,
    });
  });

  it("authorizes each Connect lifecycle action per role and tenant", async () => {
    const principals: PrincipalSource = {
      principal: (id) => {
        if (id === "u-viewer") return principalIn(id, "viewer", ORG_1);
        if (id === "u-op") return principalIn(id, "operator", ORG_1);
        return null;
      },
    };

    const authorizer = connectEventAuthorizer({
      policy,
      principals,
      permissions: fullMap,
      row: (input) =>
        input.action === "unsubscribe"
          ? {
              id: input.subscriptionId ?? "sub-1",
              organization_id: input.tenantId,
              connector_id: input.connectorId ?? "slack",
            }
          : undefined,
    });

    // Viewer can list in ORG_1, denied for mutating / discovery actions
    await expect(
      authorizer.authorize({
        action: "list",
        tenantId: ORG_1,
        userId: "u-viewer",
      }),
    ).resolves.toBe(true);

    for (const action of [
      "discover",
      "subscribe",
      "reconcile",
      "unsubscribe",
    ] as const) {
      await expect(
        authorizer.authorize({
          action,
          tenantId: ORG_1,
          userId: "u-viewer",
          connectorId: "slack",
        }),
      ).resolves.toBe(false);
    }

    // Operator can perform all five actions in ORG_1
    for (const action of CONNECT_EVENT_ACTIONS) {
      await expect(
        authorizer.authorize({
          action,
          tenantId: ORG_1,
          userId: "u-op",
          connectorId: "slack",
          subscriptionId: "sub-1",
          eventName: "message.posted",
        }),
      ).resolves.toBe(true);
    }

    // Operator is denied in another tenant ORG_2
    await expect(
      authorizer.authorize({
        action: "subscribe",
        tenantId: ORG_2,
        userId: "u-op",
      }),
    ).resolves.toBe(false);
  });

  it("fails closed on unmapped actions, missing userId/tenantId, approval-required, and thrown errors", async () => {
    const errors: unknown[] = [];
    const principals: PrincipalSource = {
      principal: (id) => {
        if (id === "u-gated") return principalIn(id, "gated", ORG_1);
        if (id === "u-op") return principalIn(id, "operator", ORG_1);
        if (id === "boom") {
          throw new Error("store failure");
        }
        return null;
      },
    };

    const authorizer = connectEventAuthorizer({
      policy,
      principals,
      permissions: {
        list: permissions.connectEvent.list,
        unsubscribe: permissions.connectEvent.unsubscribe,
      },
      onError: (error) => {
        errors.push(error);
      },
    });

    // Unmapped action ('discover') denies
    await expect(
      authorizer.authorize({
        action: "discover",
        tenantId: ORG_1,
        userId: "u-op",
      }),
    ).resolves.toBe(false);

    // Missing userId or empty tenantId denies
    await expect(
      authorizer.authorize({ action: "list", tenantId: ORG_1 }),
    ).resolves.toBe(false);
    await expect(
      authorizer.authorize({ action: "list", tenantId: "", userId: "u-op" }),
    ).resolves.toBe(false);

    // approval-required does not silently grant (boolean hook fails closed)
    await expect(
      authorizer.authorize({
        action: "unsubscribe",
        tenantId: ORG_1,
        userId: "u-gated",
      }),
    ).resolves.toBe(false);

    // Thrown error denies and reports to onError
    await expect(
      authorizer.authorize({ action: "list", tenantId: ORG_1, userId: "boom" }),
    ).resolves.toBe(false);
    expect(errors).toHaveLength(1);
  });

  it("supports custom resolveUserId and row loader for instance checks", async () => {
    const principals: PrincipalSource = {
      principal: (id) =>
        id === "u-op" ? principalIn(id, "operator", ORG_1) : null,
    };

    const authorizer = connectEventAuthorizer({
      policy,
      principals,
      permissions: fullMap,
      resolveUserId: () => "u-op",
      row: (input) =>
        input.subscriptionId === "sub-exists"
          ? {
              id: "sub-exists",
              organization_id: input.tenantId,
              connector_id: "slack",
            }
          : null,
    });

    await expect(
      authorizer.authorize({
        action: "unsubscribe",
        tenantId: ORG_1,
        subscriptionId: "sub-exists",
      }),
    ).resolves.toBe(true);

    await expect(
      authorizer.authorize({
        action: "unsubscribe",
        tenantId: ORG_1,
        subscriptionId: "sub-missing",
      }),
    ).resolves.toBe(false);
  });
});
