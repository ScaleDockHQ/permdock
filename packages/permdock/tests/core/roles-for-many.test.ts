import { describe, expect, it } from "vitest";

import type { CustomRoleSource } from "../../src/core/interfaces.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { CustomRole, Principal } from "../../src/core/subject.ts";

import { customRoleSource } from "../../src/core/custom-role-source.ts";
import { instanceCache } from "../../src/core/instance-cache.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDock, getPermDockSync } from "../../src/core/permdock.ts";
import { testCustomRoleSource } from "../../src/testing/conformance/identity.ts";
import { policy } from "../fixtures/named-scopes.ts";

const stored: readonly CustomRole[] = [
  { tenant: "T", name: "mechanic", grants: [{ permission: "asset.update" }] },
  { tenant: "B", name: "dispatcher", grants: [{ permission: "quote.read" }] },
  { tenant: "Z", name: "dispatcher", grants: [{ permission: "quote.read" }] },
];

const member = (
  roles: Readonly<Record<string, readonly string[]>>,
  tenant = "T",
): Principal => ({
  id: "u1",
  roles: [],
  tenant,
  memberships: Object.entries(roles).map(([id, held]) => ({
    scope: "organization",
    id,
    roles: [...held],
    via: "staff",
  })),
});

const keysIn = (permdock: PermDock, tenant: string): string[] =>
  permdock.grantedPermissions({ tenant }).map((leaf) => leaf.key);

type Read = {
  readonly method: string;
  readonly tenants: readonly string[];
  readonly held: readonly string[];
};

function counting(reads: Read[], roles = stored): CustomRoleSource {
  return {
    rolesFor(tenant, context) {
      reads.push({
        method: "rolesFor",
        tenants: [tenant],
        held: context?.held ?? [],
      });
      return roles.filter((role) => role.tenant === tenant);
    },
    rolesForMany(tenants, context) {
      reads.push({
        method: "rolesForMany",
        tenants,
        held: context?.held ?? [],
      });
      return [...roles];
    },
  };
}

describe("CustomRoleSource.rolesForMany", () => {
  it("passes independent copies of the ordered union to the batch and shared reads", () => {
    const held: (readonly string[])[] = [];
    getPermDockSync(
      policy,
      member({ T: ["member", "admin"], B: ["admin", "viewer"] }),
      {
        customRoles: {
          rolesFor: () => [],
          rolesForMany(_tenants, context) {
            const names = context?.held ?? [];
            held.push([...names]);
            // SAFETY: a source can mutate the plain array it received at runtime.
            (names as string[]).pop();
            return [];
          },
          sharedRoles(context) {
            held.push(context?.held ?? []);
            return [];
          },
        },
      },
    );
    expect(held).toStrictEqual([
      ["member", "admin", "viewer"],
      ["member", "admin", "viewer"],
    ]);
  });

  it("reads the roles of every tenant of the subject in one call", () => {
    const reads: Read[] = [];
    const permdock = getPermDockSync(
      policy,
      member({ T: ["mechanic"], B: ["dispatcher"] }),
      { customRoles: counting(reads) },
    );
    expect(reads).toStrictEqual([
      {
        method: "rolesForMany",
        tenants: ["T", "B"],
        held: ["mechanic", "dispatcher"],
      },
    ]);
    expect(keysIn(permdock, "T")).toStrictEqual(["asset.update"]);
    expect(keysIn(permdock, "B")).toStrictEqual(["quote.read"]);
  });

  it("grants what the per-tenant reads grant", () => {
    const subject = member({ T: ["mechanic"], B: ["dispatcher"] });
    const { rolesFor } = counting([]);
    const many = getPermDockSync(policy, subject, {
      customRoles: counting([]),
    });
    const each = getPermDockSync(policy, subject, {
      customRoles: { rolesFor },
    });
    for (const tenant of ["T", "B"]) {
      expect(keysIn(many, tenant)).toStrictEqual(keysIn(each, tenant));
      expect(keysIn(many, tenant)).toHaveLength(1);
    }
  });

  it("keeps calling rolesFor for a subject of one tenant", () => {
    const reads: Read[] = [];
    getPermDockSync(policy, member({ T: ["mechanic"] }), {
      customRoles: counting(reads),
    });
    expect(reads).toStrictEqual([
      { method: "rolesFor", tenants: ["T"], held: ["mechanic"] },
    ]);
  });

  it("ignores a role of a tenant it did not ask for, and junk", () => {
    const permdock = getPermDockSync(
      policy,
      member({ T: ["dispatcher"], B: ["viewer"] }),
      {
        customRoles: {
          rolesFor: () => [],
          rolesForMany: () => [
            // SAFETY: a store answering junk; the loader must drop it.
            null as unknown as CustomRole,
            // SAFETY: a role with no tenant; the loader must drop it.
            {
              name: "dispatcher",
              grants: [{ permission: "quote.read" }],
            } as unknown as CustomRole,
            {
              tenant: "Z",
              name: "dispatcher",
              grants: [{ permission: "quote.read" }],
            },
          ],
        },
      },
    );
    expect(keysIn(permdock, "T")).toStrictEqual([]);
  });

  it("reads no role and reports the source when the call throws", () => {
    const auth: unknown[] = [];
    const permdock = getPermDockSync(
      policy,
      member({ T: ["mechanic"], B: ["dispatcher"] }),
      {
        customRoles: {
          name: "roles-table",
          rolesFor: () => [...stored],
          rolesForMany: () => {
            throw new Error("down");
          },
        },
      },
    );
    permdock.on("auth", (event) => {
      auth.push(event);
    });
    expect(keysIn(permdock, "T")).toStrictEqual([]);
    expect(auth).toContainEqual({
      reason: "source-threw",
      source: "customRoles",
      name: "roles-table",
    });
  });

  it("reads no role when the call rejects or answers no list", async () => {
    const subject = member({ T: ["mechanic"], B: ["dispatcher"] });
    const rejected = await getPermDock(policy, subject, {
      customRoles: {
        rolesFor: () => [...stored],
        rolesForMany: () => Promise.reject(new Error("down")),
      },
    });
    expect(keysIn(rejected, "T")).toStrictEqual([]);
    const junk = getPermDockSync(policy, subject, {
      customRoles: {
        rolesFor: () => [...stored],
        // SAFETY: a store answering junk; the loader must read no role.
        rolesForMany: () => "roles" as unknown as CustomRole[],
      },
    });
    expect(keysIn(junk, "T")).toStrictEqual([]);
  });
});

describe("memoryCustomRoleSource rolesForMany", () => {
  it("answers the roles of the tenants asked for, each once", async () => {
    const source = memoryCustomRoleSource(stored);
    expect(await source.rolesForMany?.(["B", "T", "B"])).toStrictEqual([
      stored[1],
      stored[0],
    ]);
    expect(await source.rolesForMany?.([])).toStrictEqual([]);
  });

  testCustomRoleSource(memoryCustomRoleSource(stored), {
    tenant: "T",
    tenants: ["B", "none"],
    declared: [...policy.rolesByName.keys()],
    every: ["mechanic"],
  });
});

describe("customRoleSource rolesForMany", () => {
  it("has no rolesForMany when the reader has none", () => {
    expect(
      customRoleSource({ rolesFor: () => [] }).rolesForMany,
    ).toBeUndefined();
  });

  it("keeps only the roles of the tenants asked for", async () => {
    const source = customRoleSource({
      rolesFor: () => [],
      rolesForMany: () =>
        Promise.resolve([
          // SAFETY: a store answering junk; the source must drop it.
          null as unknown as CustomRole,
          ...stored,
        ]),
    });
    expect(await source.rolesForMany?.(["T", "B"])).toStrictEqual([
      stored[0],
      stored[1],
    ]);
  });

  it("skips the read with read 'held' while every held role is declared", () => {
    const reads: Read[] = [];
    const { rolesFor, rolesForMany } = counting(reads);
    const source = customRoleSource(
      // SAFETY: counting() always sets rolesForMany.
      { rolesFor, rolesForMany: rolesForMany as never },
      { read: "held", policy },
    );
    getPermDockSync(policy, member({ T: ["admin"], B: ["viewer"] }), {
      customRoles: source,
    });
    expect(reads).toStrictEqual([]);
    getPermDockSync(policy, member({ T: ["admin"], B: ["dispatcher"] }), {
      customRoles: source,
    });
    expect(reads.map((read) => read.method)).toStrictEqual(["rolesForMany"]);
  });

  testCustomRoleSource(
    customRoleSource({
      rolesFor: () => [...stored],
      rolesForMany: () => [...stored],
    }),
    {
      tenant: "T",
      tenants: ["B"],
      declared: [...policy.rolesByName.keys()],
      every: ["mechanic"],
    },
  );
});

describe("instanceCache customRoles rolesForMany", () => {
  it("keeps the answer per tenant list and held roles", async () => {
    const reads: Read[] = [];
    const cached = instanceCache().customRoles(counting(reads));
    const memo = <T>(_key: string, read: () => T): T => read();
    await cached.rolesForMany?.(["T", "B"], { held: ["mechanic"], memo });
    await cached.rolesForMany?.(["B", "T"], { held: ["mechanic"] });
    expect(reads).toHaveLength(1);
    await cached.rolesForMany?.(["T", "Z"], { held: ["mechanic"] });
    await cached.rolesForMany?.(["T", "B"], { held: [] });
    expect(reads).toHaveLength(3);
  });

  it("has no rolesForMany when the source has none", () => {
    expect(
      instanceCache().customRoles({ rolesFor: () => [] }),
    ).not.toHaveProperty("rolesForMany");
  });
});
