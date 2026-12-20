import { describe, expect, it } from "vitest";

import type { CustomRole } from "../../src/core/subject.ts";

import {
  ceilingGrants,
  customGrantsFor,
  customGrantsOfKey,
  indexCustomRoles,
  isCustomRoleName,
  isKnownCustomRole,
  resolveCustomRole,
  unknownLevelsFor,
  validateCustomRole,
} from "../../src/core/custom-roles.ts";
import { allow, deny } from "../../src/core/grant-builders.ts";
import { plan } from "../../src/core/grantee.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { expandRoleNames } from "../../src/core/role-loading.ts";
import { collectSnapshotGrants } from "../../src/core/snapshot-grants.ts";
import { defineRoles } from "../../src/core/vocabulary.ts";

const permissions = definePermissions({
  post: resource({
    id: "id",
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
const roles = defineRoles({
  admin: { on: "tenant" },
  viewer: { on: "tenant" },
});
const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { tenant: { key: "orgId" } },
    subject: (user: { readonly id: string } | null) =>
      user === null ? null : { id: user.id },
    roles: [
      role(roles.admin, [
        allow(permissions.post.read),
        allow(permissions.post.update),
        deny(permissions.post.update, { where: { id: "locked" } }),
      ]),
      role(roles.viewer, [allow(permissions.post.read)]),
    ],
  },
);

describe("custom role resolution index", () => {
  it("answers the same ceiling array for the same policy and scope", () => {
    expect(ceilingGrants(policy, "tenant")).toBe(
      ceilingGrants(policy, "tenant"),
    );
    expect(ceilingGrants(policy, "tenant")).toHaveLength(3);
  });

  it("keeps a restricted ceiling distinct from the full one", () => {
    const narrowed = ceilingGrants(policy, "tenant", ["viewer"]);
    expect(narrowed).toHaveLength(1);
    expect(ceilingGrants(policy, "tenant")).toHaveLength(3);
  });

  it("resolves a role to the same grants on every call", () => {
    const custom = {
      name: "reader",
      tenant: "t1",
      includes: ["admin"],
      grants: [{ permission: "post.read" }],
    };
    const first = resolveCustomRole(policy, custom);
    const second = resolveCustomRole(policy, custom);
    expect(second).toStrictEqual(first);
    expect(first.grants.length).toBeGreaterThan(0);
  });

  it("keeps plan gates and only the source roles' denies on frozen grants", () => {
    const gated = definePolicy(
      { permissions, roles },
      {
        scopes: { tenant: { key: "orgId" } },
        subject: () => null,
        roles: [
          role(roles.admin, [
            deny(permissions.post.read, { where: { id: "locked" } }),
          ]),
          role(roles.viewer, [deny(permissions.post.read)]),
        ],
        grants: [
          allow(permissions.post.read, { to: [roles.admin, plan("pro")] }),
        ],
      },
    );
    const custom = {
      name: "reader",
      tenant: "t1",
      grants: [{ permission: "post.read" }],
    };
    const { grants } = resolveCustomRole(gated, custom);
    const target = { kind: "role", role: "reader", scope: "tenant" };
    expect(grants).toMatchObject([
      { effect: "allow", to: [target, plan("pro")] },
      { effect: "deny", to: target, where: { field: "id", value: "locked" } },
    ]);
    expect(
      grants.every(
        (grant) => Object.isFrozen(grant) && Object.isFrozen(grant.to),
      ),
    ).toBe(true);
    expect(
      Array.isArray(grants[0]?.to) && grants[0].to.every(Object.isFrozen),
    ).toBe(true);
    custom.name = "other";
    expect(grants.every((grant) => grant.role === "reader")).toBe(true);
    expect(validateCustomRole(gated, custom).permissions).toStrictEqual([
      "post.read",
    ]);
  });
});

describe("custom role lookup", () => {
  const many = Array.from({ length: 200 }, (_, index) => ({
    name: `c${String(index)}`,
    tenant: "t1",
    grants: [{ permission: "post.read" }],
  }));
  const lookup = indexCustomRoles(policy, many);

  it("agrees with the scanning lookups", () => {
    expect(lookup.grants).toStrictEqual(customGrantsFor(policy, many));
    expect(lookup.unknownLevels).toStrictEqual(unknownLevelsFor(policy, many));
    for (const name of ["c0", "c199", "nope"]) {
      for (const tenant of ["t1", "t2", undefined]) {
        expect(isKnownCustomRole(lookup, name, tenant)).toBe(
          isCustomRoleName(name, many, tenant),
        );
      }
    }
  });

  it("keeps name visibility and diagnostics for unheld, shadowed and malformed roles", () => {
    const catalog: CustomRole[] = [
      {
        name: "shared",
        tenant: "t1",
        grants: [{ permission: "post.read", level: "shadowed" }],
      },
      { name: "shared", shared: true },
      { name: "global", scope: "global" },
      {
        name: "unheld",
        tenant: "t2",
        grants: [
          { permission: "post.read", level: "missing" },
          { permission: "post.update", qualifier: "missing" },
        ],
      },
      // SAFETY: stored input may have a forbidden tenant on a shared role.
      { name: "invalid", shared: true, tenant: "t1" } as unknown as CustomRole,
    ];
    const indexed = indexCustomRoles(policy, catalog);
    for (const tenant of ["t1", "t2", undefined]) {
      for (const item of catalog) {
        expect(isCustomRoleName(item.name, catalog, tenant)).toBe(
          isKnownCustomRole(indexed, item.name, tenant),
        );
      }
    }
    expect(indexed.unknownLevels).toStrictEqual([
      { role: "unheld", permission: "post.read", level: "missing" },
    ]);
    expect(indexed.unknownQualifiers).toStrictEqual([
      { role: "unheld", permission: "post.update", qualifier: "missing" },
    ]);
  });

  it("answers the grants of a key from the index", () => {
    expect(customGrantsOfKey(lookup, "post.read")).toHaveLength(
      lookup.grants.length,
    );
    expect(customGrantsOfKey(lookup, "post.update")).toHaveLength(0);
  });

  it("expands a role-name list once per tenant", () => {
    const names = ["admin", "c1", "ghost"];
    const declared = new Set(["admin", "viewer"]);
    const first = expandRoleNames(names, declared, many, "t1", lookup);
    expect(first).toStrictEqual({ roles: ["admin"], unknown: ["ghost"] });
    expect(expandRoleNames(names, declared, many, "t1", lookup)).toBe(first);
    expect(
      expandRoleNames(names, declared, many, "t2", lookup).unknown,
    ).toStrictEqual(["c1", "ghost"]);
  });
});

describe("custom role holders in a snapshot", () => {
  it("attaches a tenant role's grants to the memberships of that tenant that name it", () => {
    const customRoles = ["t0", "t1", "t2", "t3"].map((tenant) => ({
      name: "c",
      tenant,
      grants: [{ permission: "post.read" }],
    }));
    const subject = {
      principal: {
        id: "u1",
        memberships: [
          { scope: "tenant", id: "t0", roles: ["c"] },
          { scope: "tenant", id: "t1", roles: ["viewer"] },
          { scope: "tenant", id: "t2", roles: ["c"] },
        ],
      },
      context: {},
    };
    const held = collectSnapshotGrants(policy, subject, customRoles)
      .filter((item) => item.grant.role === "c")
      .map((item) => item.membership?.id ?? "")
      .toSorted((a, b) => a.localeCompare(b));
    expect(held).toStrictEqual(["t0", "t0", "t2", "t2"]);
  });
});
