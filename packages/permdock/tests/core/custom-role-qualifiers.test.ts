import { Temporal } from "temporal-polyfill";
import { describe, expect, it } from "vitest";

import type { ScanResult } from "../../src/cli/types.ts";
import type { QualifierSource } from "../../src/core/qualifiers.ts";
import type { CustomRole, Membership } from "../../src/core/subject.ts";

import { buildCatalog } from "../../src/cli/catalog-doc.ts";
import { diffCatalogs } from "../../src/cli/diff/diff.ts";
import { customRoleRecord } from "../../src/core/custom-role-record.ts";
import {
  customRoleClaim,
  parseCustomRoleEntry,
  resolveCustomRole,
  validateCustomRole,
} from "../../src/core/custom-roles.ts";
import { decideCustomRole } from "../../src/core/decide-custom-role.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDock, getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { memoryQualifierSource } from "../../src/core/qualifiers.ts";
import { role } from "../../src/core/role-builder.ts";
import { snapshotFor } from "../../src/core/snapshot-for.ts";
import { defineRoles } from "../../src/core/vocabulary.ts";
import { testQualifierSource } from "../../src/testing/conformance/qualifiers.ts";

const permissions = definePermissions({
  customRecord: resource({
    id: "id",
    actions: ["read", "update"],
    collection: ["create"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
    qualifier: { field: "objectType" },
  }),
  note: resource({
    id: "id",
    actions: ["read"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  member: resource({ collection: { assignRole: { manageRoles: true } } }),
});

const roles = defineRoles({
  admin: { on: "tenant" },
  reader: { on: "tenant" },
  steward: { on: "tenant", meta: { manageRoles: true } },
});

const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { tenant: { key: "orgId" } },
    subject: (user: { readonly id: string } | null) =>
      user === null ? null : { id: user.id },
    roles: [
      role(roles.admin, [
        allow(permissions.customRecord.read),
        allow(permissions.customRecord.update),
        allow(permissions.customRecord.create),
        allow(permissions.note.read),
      ]),
      role(roles.reader, [allow(permissions.customRecord.read)]),
      role(roles.steward, []),
    ],
  },
);

const horse = { id: "r1", orgId: "acme", objectType: "horse" };
const wedding = { id: "r2", orgId: "acme", objectType: "wedding" };
const otherTenantHorse = { id: "r3", orgId: "globex", objectType: "horse" };

const horseReader: CustomRole = {
  tenant: "acme",
  name: "horse-reader",
  grants: [{ permission: "customRecord.read", qualifier: "horse" }],
};

const types = memoryQualifierSource({
  customRecord: { acme: ["horse", "wedding"], globex: ["horse"] },
});

const known = (name: string, value: string, tenant?: string): boolean =>
  name === "customRecord" &&
  tenant === "acme" &&
  ["horse", "wedding"].includes(value);

function subjectIn(memberships: readonly Membership[]) {
  return { principal: { id: "u1", memberships, tenant: "acme" }, context: {} };
}

function permdockFor(
  memberships: readonly Membership[],
  customRoles: readonly CustomRole[],
  qualifiers: QualifierSource | null = types,
) {
  return getPermDockSync(policy, subjectIn(memberships), {
    tenant: "acme",
    customRoles: memoryCustomRoleSource(customRoles),
    ...(qualifiers === null ? {} : { qualifiers }),
  });
}

const holds = (name: string): readonly Membership[] => [
  { scope: "tenant", id: "acme", roles: [name] },
];

describe("resource qualifier", () => {
  it("rejects a malformed field, a resource without instance actions, or levels alongside", () => {
    expect(() =>
      definePermissions({
        record: resource({
          id: "id",
          actions: ["read"],
          // SAFETY: a deliberately malformed option, which resource() must reject.
          qualifier: { field: 3 } as unknown as { field: string },
        }),
      }),
    ).toThrow(/qualifier on 'record'/u);
    expect(() =>
      definePermissions({
        record: resource({
          collection: ["create"],
          qualifier: { field: "objectType" },
        }),
      }),
    ).toThrow(/no instance actions/u);
    expect(() =>
      definePermissions({
        record: resource({
          id: "id",
          actions: ["read"],
          levels: { all: {} },
          qualifier: { field: "objectType" },
        }),
      }),
    ).toThrow(/both levels and a qualifier/u);
  });

  it("records the field on the policy and in the fingerprint", () => {
    expect(policy.qualifiers).toStrictEqual({ customRecord: "objectType" });
    const plain = definePolicy(
      definePermissions({
        customRecord: resource({ id: "id", actions: ["read"] }),
      }),
      { roles: [], subject: () => null },
    );
    const qualified = definePolicy(
      definePermissions({
        customRecord: resource({
          id: "id",
          actions: ["read"],
          qualifier: { field: "objectType" },
        }),
      }),
      { roles: [], subject: () => null },
    );
    expect(plain.qualifiers).toBeUndefined();
    expect(qualified.fingerprint).not.toBe(plain.fingerprint);
  });
});

describe("resolving a qualified grant", () => {
  it("ANDs the qualifier into each ceiling grant and marks it", () => {
    const resolved = resolveCustomRole(policy, horseReader, {
      qualifiers: known,
    });
    expect(resolved.dropped).toStrictEqual([]);
    // admin and reader both allow it: one narrowed grant per ceiling grant
    expect(
      resolved.grants.map((grant) => [grant.permission.key, grant.qualifier]),
    ).toStrictEqual([
      ["customRecord.read", "horse"],
      ["customRecord.read", "horse"],
    ]);
    expect(JSON.stringify(resolved.grants[0]?.where)).toContain(
      '{"op":"eq","field":"objectType","value":"horse"}',
    );
  });

  it("drops every qualified grant without a qualifier check: fail-closed", () => {
    const resolved = resolveCustomRole(policy, horseReader);
    expect(resolved.grants).toStrictEqual([]);
    expect(resolved.dropped).toStrictEqual([
      {
        permission: "customRecord.read",
        reason: "unknown-qualifier",
        qualifier: "horse",
      },
    ]);
    expect(validateCustomRole(policy, horseReader).ok).toBe(false);
    expect(
      validateCustomRole(policy, horseReader, { qualifiers: known }),
    ).toStrictEqual({
      ok: true,
      permissions: ["customRecord.read"],
      dropped: [],
      renamed: [],
    });
  });

  it("drops an unknown value only, keeping the role's other grants", () => {
    const typo: CustomRole = {
      tenant: "acme",
      name: "typo",
      grants: [
        { permission: "customRecord.read", qualifier: "hrose" },
        { permission: "customRecord.read", qualifier: "wedding" },
        { permission: "note.read" },
      ],
    };
    const resolved = resolveCustomRole(policy, typo, { qualifiers: known });
    expect(resolved.dropped).toStrictEqual([
      {
        permission: "customRecord.read",
        reason: "unknown-qualifier",
        qualifier: "hrose",
      },
    ]);
    expect(
      resolved.grants.map((grant) => [grant.permission.key, grant.qualifier]),
    ).toStrictEqual([
      ["customRecord.read", "wedding"],
      ["customRecord.read", "wedding"],
      ["note.read", undefined],
    ]);
  });

  it("removes the permission for a qualifier the resource cannot take, or on a collection action", () => {
    const resolved = resolveCustomRole(
      policy,
      {
        tenant: "acme",
        name: "odd",
        includes: ["admin"],
        grants: [
          { permission: "note.read", qualifier: "horse" },
          { permission: "customRecord.create", qualifier: "horse" },
        ],
      },
      { qualifiers: () => true },
    );
    expect(resolved.dropped).toStrictEqual([
      {
        permission: "note.read",
        reason: "unknown-qualifier",
        qualifier: "horse",
      },
      {
        permission: "customRecord.create",
        reason: "unknown-qualifier",
        qualifier: "horse",
      },
    ]);
    const keys = resolved.grants.map((grant) => grant.permission.key);
    expect(keys).not.toContain("note.read");
    expect(keys).not.toContain("customRecord.create");
    expect(keys).toContain("customRecord.read");
  });

  it("refuses a qualifier on a deny, beside a level, or outside the grammar", () => {
    const resolved = resolveCustomRole(
      policy,
      {
        tenant: "acme",
        name: "odd",
        grants: [
          {
            permission: "customRecord.update",
            effect: "deny",
            qualifier: "horse",
          },
          { permission: "customRecord.read", qualifier: "a@b" },
          { permission: "customRecord.read", qualifier: "horse", level: "own" },
        ],
      },
      { qualifiers: () => true },
    );
    expect(resolved.dropped).toStrictEqual([
      { permission: "customRecord.update", reason: "condition-not-allowed" },
      {
        permission: "customRecord.read",
        reason: "unknown-qualifier",
        qualifier: "a@b",
      },
      { permission: "customRecord.read", reason: "condition-not-allowed" },
    ]);
    expect(resolved.grants).toStrictEqual([]);
  });

  it("drops a qualifier the check throws on", () => {
    const resolved = resolveCustomRole(policy, horseReader, {
      qualifiers: () => {
        throw new Error("down");
      },
    });
    expect(resolved.grants).toStrictEqual([]);
  });

  it("writes and parses the stored form <permission>@<qualifier>", () => {
    expect(customRoleClaim([horseReader])).toStrictEqual({
      "horse-reader": ["customRecord.read@horse"],
    });
    expect(
      parseCustomRoleEntry(policy, "customRecord.read@horse", {
        tenant: "acme",
        qualifiers: known,
      }),
    ).toStrictEqual({
      ok: true,
      permission: "customRecord.read",
      qualifier: "horse",
    });
    expect(
      parseCustomRoleEntry(policy, "customRecord.read@cow", {
        tenant: "acme",
        qualifiers: known,
      }),
    ).toStrictEqual({ ok: false, cause: "unknown-qualifier" });
    expect(
      parseCustomRoleEntry(policy, "customRecord.read@horse"),
    ).toStrictEqual({ ok: false, cause: "unknown-qualifier" });
  });
});

describe("evaluating a qualified custom role", () => {
  it("reads horse records and no other custom records", () => {
    const permdock = permdockFor(holds("horse-reader"), [horseReader]);
    expect(permdock.can(permissions.customRecord.read, horse)).toBe(true);
    expect(permdock.can(permissions.customRecord.read, wedding)).toBe(false);
    expect(permdock.can(permissions.customRecord.read, otherTenantHorse)).toBe(
      false,
    );
    expect(permdock.can(permissions.customRecord.update, horse)).toBe(false);
  });

  it("ORs several qualifiers, and an unqualified allow reaches every type", () => {
    const both = permdockFor(holds("both"), [
      {
        tenant: "acme",
        name: "both",
        grants: [
          { permission: "customRecord.read", qualifier: "horse" },
          { permission: "customRecord.read", qualifier: "wedding" },
        ],
      },
    ]);
    expect(both.can(permissions.customRecord.read, horse)).toBe(true);
    expect(both.can(permissions.customRecord.read, wedding)).toBe(true);
    const wide = permdockFor(holds("wide"), [
      {
        tenant: "acme",
        name: "wide",
        grants: [
          { permission: "customRecord.read", qualifier: "horse" },
          { permission: "customRecord.read" },
        ],
      },
    ]);
    expect(wide.can(permissions.customRecord.read, wedding)).toBe(true);
  });

  it("denies an unknown value with unknown-qualifier, in events and explain", () => {
    const auth: unknown[] = [];
    const permdock = permdockFor(holds("typo"), [
      {
        tenant: "acme",
        name: "typo",
        grants: [{ permission: "customRecord.read", qualifier: "hrose" }],
      },
    ]);
    permdock.on("auth", (event) => {
      auth.push(event);
    });
    expect(permdock.can(permissions.customRecord.read, horse)).toBe(false);
    expect(auth).toContainEqual(
      expect.objectContaining({
        reason: "schema",
        cause: expect.stringMatching(
          /^unknown-qualifier: typo grants customRecord\.read/u,
        ),
      }),
    );
    const explained = permdock.explain(permissions.customRecord.read, horse);
    expect(explained.trace.skipped).toContainEqual({
      role: "typo",
      permission: "customRecord.read",
      effect: "allow",
      why: "unknown-qualifier",
      qualifier: "hrose",
    });
  });

  it("denies when no QualifierSource is configured", () => {
    const permdock = permdockFor(holds("horse-reader"), [horseReader], null);
    expect(permdock.can(permissions.customRecord.read, horse)).toBe(false);
  });

  it("checks values in the custom role's own tenant", () => {
    const permdock = permdockFor(holds("horse-reader"), [horseReader], {
      known: ({ tenant, values }) => (tenant === "globex" ? values : []),
    });
    expect(permdock.can(permissions.customRecord.read, horse)).toBe(false);
  });

  it("denies when the source throws or rejects, and reports source-threw", async () => {
    for (const answer of [
      (): readonly string[] => {
        throw new Error("down");
      },
      (): Promise<readonly string[]> => Promise.reject(new Error("down")),
    ]) {
      const auth: unknown[] = [];
      const permdock = await getPermDock(
        policy,
        subjectIn(holds("horse-reader")),
        {
          tenant: "acme",
          customRoles: memoryCustomRoleSource([horseReader]),
          qualifiers: { name: "types", known: answer },
        },
      );
      permdock.on("auth", (event) => {
        auth.push(event);
      });
      expect(permdock.can(permissions.customRecord.read, horse)).toBe(false);
      expect(auth).toContainEqual({
        reason: "source-threw",
        source: "qualifiers",
        name: "types",
      });
    }
  });

  it("asks once per resource and tenant, with sorted distinct values", async () => {
    const asked: unknown[] = [];
    const permdock = await getPermDock(
      policy,
      subjectIn(holds("horse-reader")),
      {
        tenant: "acme",
        customRoles: memoryCustomRoleSource([
          horseReader,
          {
            tenant: "acme",
            name: "more",
            grants: [
              { permission: "customRecord.update", qualifier: "wedding" },
              { permission: "customRecord.read", qualifier: "horse" },
            ],
          },
        ]),
        qualifiers: {
          known: async (query) => {
            asked.push(query);
            return query.values;
          },
        },
      },
    );
    expect(asked).toStrictEqual([
      {
        resource: "customRecord",
        tenant: "acme",
        values: ["horse", "wedding"],
      },
    ]);
    expect(permdock.can(permissions.customRecord.read, horse)).toBe(true);
  });

  it("agrees with fromSnapshot, inline and through a tenant record", () => {
    const memberships = holds("horse-reader");
    const server = permdockFor(memberships, [horseReader]);
    const snapshot = server.snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("expected JSON snapshot");
    }
    const client = fromSnapshot(JSON.parse(JSON.stringify(snapshot)));
    for (const row of [horse, wedding, otherTenantHorse]) {
      expect([
        row.id,
        client.can(permissions.customRecord.read, row),
      ]).toStrictEqual([
        row.id,
        server.can(permissions.customRecord.read, row),
      ]);
    }
    const cached = snapshotFor(policy, subjectIn(memberships), {
      tenant: "acme",
      customRoles: [horseReader],
      qualifiers: known,
      now: Temporal.Instant.from(snapshot.issuedAt),
    });
    const record = customRoleRecord(policy, [horseReader], "acme", {
      qualifiers: known,
    });
    const viaRecord = fromSnapshot(JSON.parse(JSON.stringify(cached)), {
      customRoles: [record],
    });
    expect(viaRecord.can(permissions.customRecord.read, horse)).toBe(true);
    expect(viaRecord.can(permissions.customRecord.read, wedding)).toBe(false);
    const unchecked = snapshotFor(policy, subjectIn(memberships), {
      tenant: "acme",
      customRoles: [horseReader],
    });
    expect(
      fromSnapshot(JSON.parse(JSON.stringify(unchecked)), {
        customRoles: [customRoleRecord(policy, [horseReader], "acme")],
      }).can(permissions.customRecord.read, horse),
    ).toBe(false);
  });

  it("keeps the qualifier through derive() with other custom roles", async () => {
    const base = permdockFor(holds("horse-reader"), []);
    expect(base.can(permissions.customRecord.read, horse)).toBe(false);
    const derived = await base.derive({
      customRoles: memoryCustomRoleSource([horseReader]),
    });
    expect(derived.can(permissions.customRecord.read, horse)).toBe(true);
    expect(derived.can(permissions.customRecord.read, wedding)).toBe(false);
  });
});

describe("handing out a qualified grant", () => {
  it("needs the permission unqualified; a qualified holding hands out nothing of it", () => {
    const holder = permdockFor(
      [{ scope: "tenant", id: "acme", roles: ["horse-reader", "admin"] }],
      [horseReader],
    );
    expect(
      decideCustomRole(holder, horseReader, { qualifiers: known }).outcome,
    ).toBe("granted");
    const qualifiedOnly = permdockFor(holds("horse-reader"), [horseReader]);
    expect(
      qualifiedOnly.assignablePermissions().map((leaf) => leaf.key),
    ).not.toContain("customRecord.read");
    const weddingReader: CustomRole = {
      tenant: "acme",
      name: "wedding-reader",
      grants: [{ permission: "customRecord.read", qualifier: "wedding" }],
    };
    expect(
      decideCustomRole(qualifiedOnly, weddingReader, { qualifiers: known })
        .outcome,
    ).toBe("denied");
  });

  it("denies a qualified role with validation when the editor passes no check", () => {
    const holder = permdockFor(
      [{ scope: "tenant", id: "acme", roles: ["admin"] }],
      [],
    );
    const decision = decideCustomRole(holder, horseReader);
    expect(decision.outcome).toBe("denied");
    if (decision.outcome === "denied") {
      expect(decision.denials[0]?.reason).toBe("validation");
      expect(decision.dropped[0]).toMatchObject({
        reason: "unknown-qualifier",
      });
    }
  });
});

describe("the catalog and diff", () => {
  const scan: ScanResult = {
    roots: [],
    definitionFiles: {},
    usages: {},
    unknown: [],
    dynamic: [],
    roleNames: [],
    planNames: [],
    allowKeys: [],
    snapshots: [],
    unparsed: [],
  };
  const at = "2026-12-09T00:00:00.000Z";
  const plain = definePermissions({
    customRecord: resource({
      id: "id",
      actions: ["read", "update"],
      collection: ["create"],
    }),
  });

  it("lists the qualifier field of each instance permission", () => {
    const catalog = buildCatalog(permissions, scan, at);
    const byKey = new Map(catalog.permissions.map((item) => [item.key, item]));
    expect(byKey.get("customRecord.read")?.qualifier).toBe("objectType");
    expect(byKey.get("customRecord.create")?.qualifier).toBeUndefined();
    expect(byKey.get("note.read")?.qualifier).toBeUndefined();
  });

  it("reports a removed qualifier as breaking and an added one as not", () => {
    const before = buildCatalog(permissions, scan, at);
    const after = buildCatalog(plain, scan, at);
    const removed = diffCatalogs(
      { source: "a", catalog: before, policy: undefined },
      { source: "b", catalog: after, policy: undefined },
    );
    expect(
      removed.breaking.filter((item) => item.kind === "qualifier-removed"),
    ).toHaveLength(2);
    const added = diffCatalogs(
      { source: "a", catalog: after, policy: undefined },
      { source: "b", catalog: before, policy: undefined },
    );
    expect(added.breaking.map((item) => item.kind)).not.toContain(
      "qualifier-removed",
    );
  });
});

describe("the in-process qualifier source", () => {
  testQualifierSource(types, {
    resource: "customRecord",
    tenant: "acme",
    known: ["horse", "wedding"],
    unknown: "cow",
    otherTenant: "initech",
  });
  testQualifierSource(memoryQualifierSource({ customRecord: ["horse"] }), {
    resource: "customRecord",
    known: ["horse"],
  });
});
