import { describe, expect, it } from "vitest";

import type { PermDock } from "../../src/core/permdock.ts";
import type { Subject } from "../../src/core/subject.ts";

import { toolPolicy } from "../../src/better-supabase/index.ts";
import { principal } from "../../src/conditions/refs.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { getPermDock, getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";

const permissions = definePermissions({
  customer: resource({ actions: ["read", "update", "export", "delete"] }),
});
const { customer } = permissions;
const policy = definePolicy(
  { permissions },
  {
    subject: (user: Subject) => user.principal,
    roles: [
      role("support", [
        allow(customer.read),
        allow(customer.export, { approval: "human" }),
      ]),
    ],
  },
);

const dock = (): PermDock => {
  const instance = getPermDockSync(policy, {
    principal: { id: "u_1", kind: "user", roles: ["support"] },
    context: {},
  });
  if (instance instanceof Promise) throw new TypeError("expected sync");
  return instance;
};

const tools = toolPolicy({ permdock: dock });
const ctx = {};

describe(toolPolicy, () => {
  it("grants a granted permission and shows the tool", async () => {
    expect(
      await tools.authorize(ctx, { meta: customer.read }, {}),
    ).toStrictEqual({ allowed: true });
    expect(await tools.visible(ctx, { meta: customer.read })).toBe(true);
  });

  it("refuses and hides a denied permission", async () => {
    expect(
      await tools.authorize(ctx, { meta: customer.delete }, {}),
    ).toStrictEqual({
      allowed: false,
      reason: "PermDock denied customer.delete: no-grant.",
    });
    expect(await tools.visible(ctx, { meta: customer.delete })).toBe(false);
  });

  it("refuses an approval-required call", async () => {
    expect(
      await tools.authorize(ctx, { meta: customer.export }, {}),
    ).toMatchObject({
      allowed: false,
      reason: expect.stringContaining("approval"),
    });
  });

  it("refuses and hides a tool without a permission", async () => {
    expect(await tools.authorize(ctx, { meta: undefined }, {})).toMatchObject({
      allowed: false,
    });
    expect(await tools.visible(ctx, { meta: { key: "x" } })).toBe(false);
  });

  it("refuses when the instance or the row loader throws", async () => {
    const failing = toolPolicy({
      permdock: () => Promise.reject(new Error("down")),
    });
    expect(
      await failing.authorize(ctx, { meta: customer.read }, {}),
    ).toStrictEqual({ allowed: false, reason: "The permission check failed." });
    expect(await failing.visible(ctx, { meta: customer.read })).toBe(false);
    const loader = toolPolicy({
      permdock: dock,
      data: () => {
        throw new Error("no row");
      },
    });
    expect(
      await loader.authorize(ctx, { meta: customer.read }, {}),
    ).toMatchObject({ allowed: false });
  });

  it("reports a throw to onError and stays refused when the sink throws", async () => {
    const seen: unknown[] = [];
    const failing = toolPolicy({
      permdock: () => Promise.reject(new Error("down")),
      onError: (error, context) => {
        seen.push(error instanceof Error ? error.message : error, context);
        throw new Error("sink down");
      },
    });
    expect(
      await failing.authorize(ctx, { meta: customer.read }, {}),
    ).toStrictEqual({ allowed: false, reason: "The permission check failed." });
    expect(await failing.visible(ctx, { meta: customer.read })).toBe(false);
    expect(seen).toStrictEqual([
      "down",
      { permission: "customer.read", tenant: null },
      "down",
      { permission: "customer.read", tenant: null },
    ]);
  });

  describe("step-up", () => {
    const steppable = definePolicy(
      { permissions },
      {
        subject: (user: Subject) => user.principal,
        oauthScopes: { "crm.write": [customer.export] },
        roles: [
          role("support", [
            allow(customer.read),
            allow(customer.export),
            allow(customer.update, { where: { ownerId: principal.id } }),
          ]),
        ],
      },
    );
    const withScopesDock =
      (scopes: readonly string[], actor?: Subject["actor"]) =>
      (): Promise<PermDock> =>
        getPermDock(steppable, {
          principal: { id: "u_1", kind: "user", roles: ["support"] },
          delegation: { scopes },
          ...(actor === undefined ? {} : { actor }),
          context: {},
        });
    const withScopes = (
      scopes: readonly string[],
      actor?: Subject["actor"],
    ): ReturnType<typeof toolPolicy> =>
      toolPolicy({
        policy: steppable,
        permdock: withScopesDock(scopes, actor),
      });

    it("names no scope for a permission the user does not hold", async () => {
      const policyHooks = withScopes(["customer:read"]);
      const ref = { meta: customer.delete };
      expect(await policyHooks.authorize(ctx, ref, {})).not.toHaveProperty(
        "scopes",
      );
      expect(await policyHooks.visible(ctx, ref)).toBe(false);
    });

    it("names no scope when a wider token would not help", async () => {
      const readOnly = withScopes(["customer:read"], {
        id: "a1",
        kind: "agent",
        readOnly: true,
      });
      const ref = { meta: customer.export };
      expect(await readOnly.authorize(ctx, ref, {})).not.toHaveProperty(
        "scopes",
      );
      expect(await readOnly.visible(ctx, ref)).toBe(false);
    });

    it("names the coarse scope that covers the permission, and keeps the tool listed", async () => {
      const policyHooks = withScopes(["customer:read"]);
      const ref = { meta: customer.export };
      expect(await policyHooks.authorize(ctx, ref, {})).toStrictEqual({
        allowed: false,
        reason: "PermDock denied customer.export: not-delegated.",
        scopes: ["crm.write"],
      });
      expect(await policyHooks.visible(ctx, ref)).toBe(true);
    });

    it("names the permission's own scope without a coarse one, for a row the user may change", async () => {
      const ref = { meta: customer.update };
      const hooks = (ownerId: string) =>
        toolPolicy({ permdock: withScopesDock([]), data: () => ({ ownerId }) });
      expect(await hooks("u_1").visible(ctx, ref)).toBe(true);
      expect(await hooks("u_1").authorize(ctx, ref, {})).toMatchObject({
        allowed: false,
        scopes: ["customer:update"],
      });
      expect(await hooks("u_2").authorize(ctx, ref, {})).not.toHaveProperty(
        "scopes",
      );
    });

    it("grants once the token carries the scope", async () => {
      expect(
        await withScopes(["crm.write"]).authorize(
          ctx,
          { meta: customer.export },
          {},
        ),
      ).toStrictEqual({ allowed: true });
    });
  });
});
