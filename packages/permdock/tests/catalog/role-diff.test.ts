import { describe, expect, it } from "vitest";

import type {
  CatalogDocument,
  CatalogGrant,
  CatalogRole,
} from "../../src/catalog/index.ts";

import { diffCatalogRoles } from "../../src/catalog/index.ts";

function catalog(
  roles: readonly CatalogRole[],
  grants: readonly CatalogGrant[] | undefined,
  renamedFrom?: readonly string[],
): CatalogDocument {
  return {
    $schema: "https://permdock.com/schemas/catalog-v2.json",
    version: 2,
    generatedAt: "2026-01-01T00:00:00.000Z",
    generator: "test",
    resources: {},
    permissions: [
      {
        key: "invoice.write_off",
        scope: "invoice:write_off",
        resource: "invoice",
        action: "write_off",
        arity: "instance",
        meta: {},
        usages: [],
        rowConditions: false,
        ...(renamedFrom === undefined ? {} : { renamedFrom }),
      },
    ],
    roles,
    ...(grants === undefined ? {} : { grants }),
  };
}

function grant(permission: string, role: string, extra = {}): CatalogGrant {
  return {
    permission,
    effect: "allow",
    role,
    to: { role },
    scope: "global",
    ...extra,
  };
}

describe(diffCatalogRoles, () => {
  it("reports a permission the Finance role gained", () => {
    const out = diffCatalogRoles(
      catalog([{ key: "finance" }], []),
      catalog([{ key: "finance" }], [grant("invoice.write_off", "finance")]),
    );
    expect(out.grantsCompared).toBe(true);
    expect(out.roles).toStrictEqual([
      {
        role: "finance",
        status: "changed",
        attributes: [],
        permissions: [{ permission: "invoice.write_off", kind: "gained" }],
      },
    ]);
  });

  it("reports lost, changed and denied permissions and role fields", () => {
    const out = diffCatalogRoles(
      catalog(
        [{ key: "finance", max: 1 }],
        [grant("a", "finance"), grant("b", "finance")],
      ),
      catalog(
        [{ key: "finance", max: 2 }],
        [
          grant("b", "finance", { where: { x: 1 } }),
          { ...grant("c", "finance"), effect: "deny" },
        ],
      ),
    );
    expect(out.roles[0]).toStrictEqual({
      role: "finance",
      status: "changed",
      attributes: ["max"],
      permissions: [
        { permission: "a", kind: "lost" },
        { permission: "b", kind: "changed" },
        { permission: "c", kind: "denied" },
      ],
    });
  });

  it("treats a rename as no change and reports added and removed roles", () => {
    const out = diffCatalogRoles(
      catalog(
        [{ key: "finance" }, { key: "old" }],
        [grant("invoice.void", "finance")],
      ),
      catalog(
        [{ key: "finance" }, { key: "new" }],
        [grant("invoice.write_off", "finance")],
        ["invoice.void"],
      ),
    );
    expect(out.roles.map((item) => [item.role, item.status])).toStrictEqual([
      ["new", "added"],
      ["old", "removed"],
    ]);
  });

  it("compares role fields only when a catalog has no grants", () => {
    const out = diffCatalogRoles(
      catalog([{ key: "a" }], undefined),
      catalog([{ key: "a", assignable: true }], undefined),
    );
    expect(out.grantsCompared).toBe(false);
    expect(out.roles).toStrictEqual([
      { role: "a", status: "changed", attributes: ["assignable"] },
    ]);
  });
});
