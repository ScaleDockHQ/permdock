import { describe, expect, it } from "vitest";

import type { CustomRole, Intent } from "../../src/index.ts";

import {
  claimsFirst,
  getPermDock,
  instanceCache,
  memoryMembershipSource,
  memoryVersionCache,
} from "../../src/index.ts";
import { permissions, policy } from "../fixtures/named-scopes.ts";

const asset = { id: "a1", organization_id: "acme", customer_id: "c1" };

const principal = {
  id: "u1",
  tenant: "acme",
  memberships: [
    { scope: "organization", id: "acme", roles: ["auditor"], via: "staff" },
  ],
  authzVersion: 4,
  customRolesVersion: 1,
};

const customRoles = {
  rolesFor(): CustomRole[] {
    return [
      {
        name: "auditor",
        tenant: "acme",
        scope: "organization",
        grants: [{ permission: "asset.read" }],
      },
    ];
  },
};

/** A source that counts its version reads; the database is at version 4 and 1. */
function counted(staleTokens?: "refused-by-database") {
  const reads = { authz: 0, customRoles: 0 };
  const base = memoryMembershipSource({ u1: principal.memberships });
  return {
    reads,
    memberships: claimsFirst(
      {
        ...base,
        version: () => {
          reads.authz += 1;
          return 4;
        },
        customRolesVersion: () => {
          reads.customRoles += 1;
          return 1;
        },
      },
      {
        onStale: "reread",
        versions: memoryVersionCache(),
        ...(staleTokens === undefined ? {} : { staleTokens }),
      },
    ),
  };
}

async function decide(
  memberships: ReturnType<typeof counted>["memberships"],
  intent: Intent,
  claims: Record<string, unknown> = {},
  cached = false,
): Promise<boolean> {
  const permdock = await getPermDock(
    policy,
    { principal: { ...principal, ...claims }, context: {} },
    {
      tenant: "acme",
      intent,
      memberships,
      customRoles,
      ...(cached ? { instances: instanceCache() } : {}),
    },
  );
  return permdock.can(permissions.asset.read, asset);
}

describe("claimsFirst with staleTokens: 'refused-by-database'", () => {
  it("reads no version for a write, with or without the instance cache", async () => {
    for (const intent of ["write", "database-write"] as const) {
      for (const cached of [false, true]) {
        const source = counted("refused-by-database");
        expect(await decide(source.memberships, intent, {}, cached)).toBe(true);
        expect(source.reads).toStrictEqual({ authz: 0, customRoles: 0 });
      }
    }
  });

  it("reads both versions live for a write without the option", async () => {
    const source = counted();
    expect(await decide(source.memberships, "write")).toBe(true);
    expect(source.reads.authz).toBeGreaterThan(0);
    expect(source.reads.customRoles).toBeGreaterThan(0);
  });

  it("reads the version of a token that carries no authz_ver claim", async () => {
    const source = counted("refused-by-database");
    await decide(source.memberships, "write", { authzVersion: undefined });
    expect(source.reads.authz).toBeGreaterThan(0);
  });

  it("keeps a read on the version cache", async () => {
    const source = counted("refused-by-database");
    expect(await decide(source.memberships, "read", { issuedAt: 0 })).toBe(
      true,
    );
    expect(source.reads.authz).toBeGreaterThan(0);
  });
});
