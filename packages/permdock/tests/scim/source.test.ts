import { describe, expect, it } from "vitest";

import type { DirectoryStore } from "../../src/scim/types.ts";

import { groupFromBody, schemasOk, userFromBody } from "../../src/scim/body.ts";
import {
  locationOf,
  parseRoute,
  tenantFromPath,
} from "../../src/scim/route.ts";
import { directoryMembershipSource } from "../../src/scim/source.ts";
import { memoryDirectoryStore } from "../../src/scim/store.ts";
import { PATCH_SCHEMA, USER_SCHEMA } from "../../src/scim/types.ts";
import { testMembershipSource } from "../../src/testing/conformance/identity.ts";

const TENANT = "o_acme";
const META = { created: "", lastModified: "" };

async function seeded(): Promise<DirectoryStore> {
  const store = memoryDirectoryStore();
  await store.putUser(TENANT, {
    id: "u_1",
    userName: "ada@example.com",
    externalId: "ext-1",
    active: true,
    meta: META,
  });
  await store.putGroup(TENANT, {
    id: "g_mapped",
    displayName: "Mapped",
    members: [{ value: "u_1" }],
    meta: META,
  });
  await store.putGroup(TENANT, {
    id: "g_none",
    displayName: "None",
    members: [{ value: "u_1" }],
    meta: META,
  });
  return store;
}

describe("directoryMembershipSource conformance", async () => {
  testMembershipSource(
    directoryMembershipSource(await seeded(), {
      groupRoles: { g_mapped: ["editor"] },
    }),
    {
      principals: [{ id: "ext-1" }, { id: "nobody" }],
      tenant: TENANT,
      expect: {
        "ext-1": [
          {
            scope: "tenant",
            id: TENANT,
            roles: ["editor"],
            via: "group:g_mapped",
            managedBy: "idp",
          },
          {
            scope: "tenant",
            id: TENANT,
            roles: [],
            via: "group:g_none",
            managedBy: "idp",
          },
        ],
        nobody: [],
      },
    },
  );
});

describe(directoryMembershipSource, () => {
  it("answers nothing without a tenant", async () => {
    const source = directoryMembershipSource(await seeded());
    expect(await source.membershipsFor({ id: "ext-1" }, {})).toStrictEqual([]);
    expect(
      await source.membershipsFor({ id: "ext-1" }, { tenant: "" }),
    ).toStrictEqual([]);
  });

  it("never answers from another tenant", async () => {
    const source = directoryMembershipSource(await seeded());
    expect(
      await source.membershipsFor({ id: "ext-1" }, { tenant: "o_other" }),
    ).toStrictEqual([]);
  });

  it("maps groups through groupRoles and gives an unmapped group no roles", async () => {
    const source = directoryMembershipSource(await seeded(), {
      groupRoles: { g_mapped: ["editor"] },
    });
    expect(
      await source.membershipsFor({ id: "ext-1" }, { tenant: TENANT }),
    ).toStrictEqual([
      {
        scope: "tenant",
        id: TENANT,
        roles: ["editor"],
        via: "group:g_mapped",
        managedBy: "idp",
      },
      {
        scope: "tenant",
        id: TENANT,
        roles: [],
        via: "group:g_none",
        managedBy: "idp",
      },
    ]);
  });

  it.each<["externalId" | "userName" | "either", string, number]>([
    ["userName", "ada@example.com", 2],
    ["userName", "ext-1", 0],
    ["externalId", "ada@example.com", 0],
    ["either", "ada@example.com", 2],
  ])("match %s finds %s in %i groups", async (match, id, count) => {
    const source = directoryMembershipSource(await seeded(), { match });
    expect(
      await source.membershipsFor({ id }, { tenant: TENANT }),
    ).toHaveLength(count);
  });

  it("fails closed when the store throws", async () => {
    const base = await seeded();
    const lookupFails = directoryMembershipSource({
      ...base,
      findUsers: () => Promise.reject(new Error("down")),
    });
    const groupsFail = directoryMembershipSource({
      ...base,
      groupsFor: () => Promise.reject(new Error("down")),
    });
    expect(
      await lookupFails.membershipsFor({ id: "ext-1" }, { tenant: TENANT }),
    ).toStrictEqual([]);
    expect(
      await groupsFail.membershipsFor({ id: "ext-1" }, { tenant: TENANT }),
    ).toStrictEqual([]);
  });
});

async function nested(
  edges: readonly (readonly [group: string, member: string])[],
): Promise<DirectoryStore> {
  const store = memoryDirectoryStore();
  await store.putUser(TENANT, {
    id: "u_1",
    userName: "ada@example.com",
    externalId: "ext-1",
    active: true,
    meta: META,
  });
  const members = new Map<string, string[]>();
  for (const [group, member] of edges) {
    members.set(group, [...(members.get(group) ?? []), member]);
  }
  for (const [id, values] of members) {
    await store.putGroup(TENANT, {
      id,
      displayName: id,
      members: values.map((value) => ({ value })),
      roles: [id.replace("g_", "r_")],
      meta: META,
    });
  }
  return store;
}

function chain(length: number): (readonly [string, string])[] {
  return Array.from({ length }, (_, index) => [
    `g_${index}`,
    index === 0 ? "u_1" : `g_${index - 1}`,
  ]);
}

async function viaOf(
  store: DirectoryStore,
  options?: Parameters<typeof directoryMembershipSource>[1],
): Promise<(string | undefined)[]> {
  const found = await directoryMembershipSource(store, options).membershipsFor(
    { id: "ext-1" },
    { tenant: TENANT },
  );
  return found.map((membership) => membership.via);
}

describe("directoryMembershipSource with nestedGroups", () => {
  it("reads only the user's own groups without the option", async () => {
    expect(await viaOf(await nested(chain(3)))).toStrictEqual(["group:g_0"]);
  });

  it("adds a membership for each group above, nearest first, with that group's roles", async () => {
    const source = directoryMembershipSource(await nested(chain(3)), {
      nestedGroups: true,
      assignable: ["r_0", "r_2"],
    });
    expect(
      await source.membershipsFor({ id: "ext-1" }, { tenant: TENANT }),
    ).toStrictEqual([
      {
        scope: "tenant",
        id: TENANT,
        roles: ["r_0"],
        via: "group:g_0",
        managedBy: "idp",
      },
      {
        scope: "tenant",
        id: TENANT,
        roles: [],
        via: "group:g_1",
        managedBy: "idp",
      },
      {
        scope: "tenant",
        id: TENANT,
        roles: ["r_2"],
        via: "group:g_2",
        managedBy: "idp",
      },
    ]);
  });

  it("stops at a cycle and lists each group once", async () => {
    const store = await nested([
      ["g_a", "u_1"],
      ["g_b", "g_a"],
      ["g_c", "g_b"],
      ["g_a", "g_c"],
      ["g_self", "g_self"],
      ["g_self", "g_a"],
    ]);
    expect(await viaOf(store, { nestedGroups: true })).toStrictEqual([
      "group:g_a",
      "group:g_b",
      "group:g_self",
      "group:g_c",
    ]);
  });

  it("lists a group reached through two groups once", async () => {
    const store = await nested([
      ["g_left", "u_1"],
      ["g_right", "u_1"],
      ["g_top", "g_left"],
      ["g_top", "g_right"],
    ]);
    expect(await viaOf(store, { nestedGroups: true })).toStrictEqual([
      "group:g_left",
      "group:g_right",
      "group:g_top",
    ]);
  });

  it.each<[string, { readonly depth: number } | true, number]>([
    ["depth 1", { depth: 1 }, 2],
    ["depth 2", { depth: 2 }, 3],
    ["the default of 8", true, 9],
    ["depth 32", { depth: 32 }, 33],
    ["a depth above 32, read as 32", { depth: 500 }, 33],
  ])("grants nothing past the bound: %s", async (_, nestedGroups, count) => {
    const via = await viaOf(await nested(chain(40)), { nestedGroups });
    expect(via).toStrictEqual(
      Array.from({ length: count }, (__, index) => `group:g_${index}`),
    );
  });

  it.each<[unknown]>([[0], [-1], [1.5], [Number.NaN], ["4"], [undefined]])(
    "reads only the user's own groups for the depth %j",
    async (depth) => {
      const via = await viaOf(await nested(chain(4)), {
        // SAFETY: a JavaScript caller can pass anything; the source must not widen on it.
        nestedGroups: { depth } as { depth: number },
      });
      expect(via).toStrictEqual(["group:g_0"]);
    },
  );

  it("answers nothing when a lookup above the user's own groups throws", async () => {
    const base = await nested(chain(3));
    const store: DirectoryStore = {
      ...base,
      groupsFor: (tenant, id) =>
        id === "g_1"
          ? Promise.reject(new Error("down"))
          : base.groupsFor(tenant, id),
    };
    expect(await viaOf(store, { nestedGroups: true })).toStrictEqual([]);
    expect(await viaOf(store)).toStrictEqual(["group:g_0"]);
  });

  it("stays in the tenant and yields nothing for an inactive user", async () => {
    const base = await nested(chain(3));
    const tenants: string[] = [];
    const store: DirectoryStore = {
      ...base,
      groupsFor: (tenant, id) => {
        tenants.push(tenant);
        return base.groupsFor(tenant, id);
      },
    };
    await viaOf(store, { nestedGroups: true });
    expect(new Set(tenants)).toStrictEqual(new Set([TENANT]));
    await base.patchUser(TENANT, "u_1", [
      { op: "replace", path: "active", value: false },
    ]);
    expect(await viaOf(base, { nestedGroups: true })).toStrictEqual([]);
  });
});

describe("directoryMembershipSource conformance with nestedGroups", async () => {
  testMembershipSource(
    directoryMembershipSource(await nested(chain(2)), { nestedGroups: true }),
    {
      principals: [{ id: "ext-1" }, { id: "nobody" }],
      tenant: TENANT,
      expect: {
        "ext-1": [
          {
            scope: "tenant",
            id: TENANT,
            roles: ["r_0"],
            via: "group:g_0",
            managedBy: "idp",
          },
          {
            scope: "tenant",
            id: TENANT,
            roles: ["r_1"],
            via: "group:g_1",
            managedBy: "idp",
          },
        ],
        nobody: [],
      },
    },
  );
});

describe("SCIM routes", () => {
  it.each<[string, string]>([
    ["https://a.example/scim/v2/o_acme/Users", "o_acme"],
    ["https://a.example/o_acme/Groups/g_1", "o_acme"],
    ["https://a.example/scim/v2/Users", ""],
    ["https://a.example/scim/Users", ""],
    ["https://a.example/Users", ""],
    ["https://a.example/nothing/here", ""],
  ])("tenantFromPath(%s) is %j", (url, tenant) => {
    expect(tenantFromPath(new Request(url))).toBe(tenant);
  });

  it.each<[string, unknown]>([
    ["/scim/v2/Users/u_1", { kind: "Users", id: "u_1" }],
    ["/scim/v2/Groups", { kind: "Groups" }],
    ["/scim/v2/ServiceProviderConfig/extra", { kind: "ServiceProviderConfig" }],
    ["/scim/v2/Schemas/urn:x", { kind: "Schemas", id: "urn:x" }],
    ["/scim/v2/Bulk", undefined],
  ])("parseRoute(%s)", (path, route) => {
    expect(parseRoute(new URL(`https://a.example${path}`))).toStrictEqual(
      route,
    );
  });

  it("builds a location from the request prefix", () => {
    expect(
      locationOf(
        new Request("https://a.example/scim/v2/o_acme/Users?x=1"),
        "Users",
        "u_1",
      ),
    ).toBe("https://a.example/scim/v2/o_acme/Users/u_1");
    expect(locationOf(new Request("https://a.example/base"), "Schemas")).toBe(
      "https://a.example/base/Schemas",
    );
  });
});

describe("SCIM bodies", () => {
  it("accepts the resource schema or the PatchOp schema", () => {
    expect(schemasOk({ schemas: [USER_SCHEMA] }, USER_SCHEMA)).toBe(true);
    expect(schemasOk({ schemas: [PATCH_SCHEMA] }, USER_SCHEMA)).toBe(true);
    expect(schemasOk({ schemas: ["urn:other"] }, USER_SCHEMA)).toBe(false);
    expect(schemasOk({}, USER_SCHEMA)).toBe(false);
  });

  it("reads emails and active from a user body", () => {
    expect(
      userFromBody(
        {
          userName: "ada",
          externalId: "e",
          active: "False",
          emails: [
            { value: "a@x", primary: true, type: "work" },
            { value: "b@x", primary: "yes", type: 1 },
            { value: 2 },
            "c@x",
          ],
        },
        "u_1",
      ),
    ).toStrictEqual({
      id: "u_1",
      userName: "ada",
      externalId: "e",
      active: false,
      emails: [{ value: "a@x", primary: true, type: "work" }, { value: "b@x" }],
      meta: META,
    });
    expect(userFromBody({ userName: "ada", active: "true" }, "")?.active).toBe(
      true,
    );
    expect(userFromBody({ userName: "ada", active: false }, "")?.active).toBe(
      false,
    );
    expect(userFromBody({ userName: "ada", active: 1 }, "")?.active).toBe(true);
    expect(userFromBody({ userName: 7 }, "")).toBeUndefined();
  });

  it("falls back to the configured roles without a roles extension", () => {
    expect(
      groupFromBody({ displayName: "Eng" }, "g", ["viewer"]),
    ).toMatchObject({ roles: ["viewer"], members: [] });
    expect(groupFromBody({ displayName: "" }, "g", undefined)).toBeUndefined();
  });
});
