import { describe, expect, it } from "vitest";

import type { SupabaseRpcClient } from "../../src/supabase/index.ts";

import { postgrestSources } from "../../src/supabase/index.ts";
import { testCustomRoleSource } from "../../src/testing/conformance/identity.ts";
import { policy } from "../fixtures/named-scopes.ts";

const TENANTS = ["o1", "o2", "o3"];

function database(): {
  readonly client: SupabaseRpcClient;
  readonly calls: string[];
} {
  const calls: string[] = [];
  return {
    calls,
    client: {
      schema() {
        return {
          async rpc(fn) {
            calls.push(fn);
            return {
              data: {
                id: "u1",
                active: true,
                roles: [],
                memberships: TENANTS.map((id) => ({
                  scope: "organization",
                  id,
                  roles: ["auditor"],
                })),
                customRoles: TENANTS.map((id) => ({
                  name: "auditor",
                  tenant: id,
                  scope: "organization",
                  grants: [{ permission: "asset.read" }],
                })),
                authzVersion: 4,
              },
              error: null,
            };
          },
        };
      },
    },
  };
}

describe("postgrestSources customRoles conformance", () => {
  testCustomRoleSource(
    postgrestSources(database().client, { policy }).customRoles({ id: "u1" }),
    { tenant: "o1", tenants: ["o2"], declared: [], policy },
  );
});

describe("postgrestSources customRoles.rolesForMany", () => {
  it("reads the subject record once for every tenant asked and ignores the rest", async () => {
    const { client, calls } = database();
    const roles = postgrestSources(client, { policy }).customRoles({
      id: "u1",
    });
    const many = await roles.rolesForMany?.(["o1", "o2"], {
      held: ["auditor"],
    });
    expect(many?.map((role) => role.tenant)).toStrictEqual(["o1", "o2"]);
    expect(calls).toStrictEqual(["subject_for"]);
  });

  it("skips the read when the subject holds only declared roles", async () => {
    const { client, calls } = database();
    const roles = postgrestSources(client, { policy }).customRoles({
      id: "u1",
    });
    const [declared] = policy.index.declaredRoles;
    expect(
      await roles.rolesForMany?.(["o1", "o2"], { held: [declared ?? ""] }),
    ).toStrictEqual([]);
    expect(calls).toStrictEqual([]);
  });

  it("is absent on a tenant-scoped source, whose function answers one tenant per call", () => {
    const roles = postgrestSources(database().client, {
      policy,
      tenantScoped: true,
    }).customRoles({ id: "u1" });
    expect(roles.rolesForMany).toBeUndefined();
  });
});
