import { describe, expect, it } from "vitest";

import type { CustomRole, Membership } from "../../src/core/subject.ts";

import {
  customRoleClaim,
  resolveCustomRole,
} from "../../src/core/custom-roles.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { memoryQualifierSource } from "../../src/core/qualifiers.ts";
import { role } from "../../src/core/role-builder.ts";
import { defineRoles } from "../../src/core/vocabulary.ts";

const org = { org: { field: "orgId", memberOf: "tenant" } } as const;

const permissions = definePermissions({
  invoice: resource({
    id: "id",
    actions: ["read", "update"],
    relations: org,
    qualifier: { field: "legalEntity" },
  }),
  quote: resource({
    id: "id",
    actions: ["read"],
    relations: org,
    qualifier: { field: "legalEntity" },
  }),
  shift: resource({
    id: "id",
    actions: ["read"],
    relations: org,
    qualifier: { field: "branch" },
  }),
  note: resource({ id: "id", actions: ["read"], relations: org }),
});

const roles = defineRoles({ admin: { on: "tenant" } });

const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { tenant: { key: "orgId" } },
    subject: (user: { readonly id: string } | null) =>
      user === null ? null : { id: user.id },
    roles: [
      role(roles.admin, [
        allow(permissions.invoice.read),
        allow(permissions.invoice.update),
        allow(permissions.quote.read),
        allow(permissions.shift.read),
        allow(permissions.note.read),
      ]),
    ],
  },
);

const known = (name: string, value: string, tenant?: string): boolean =>
  tenant === "acme" &&
  ((["invoice", "quote"].includes(name) && ["le1", "le2"].includes(value)) ||
    (name === "shift" && value === "north"));

const sources = memoryQualifierSource({
  invoice: { acme: ["le1", "le2"] },
  quote: { acme: ["le1", "le2"] },
  shift: { acme: ["north"] },
});

const entityClerk: CustomRole = {
  tenant: "acme",
  name: "entity-clerk",
  leading: { field: "legalEntity", value: "le1" },
  grants: [
    { permission: "invoice.read" },
    { permission: "invoice.update" },
    { permission: "quote.read" },
    { permission: "shift.read" },
    { permission: "note.read" },
  ],
};

function permdockFor(role_: CustomRole) {
  const memberships: readonly Membership[] = [
    { scope: "tenant", id: "acme", roles: [role_.name] },
  ];
  return getPermDockSync(
    policy,
    { principal: { id: "u1", memberships, tenant: "acme" }, context: {} },
    {
      tenant: "acme",
      customRoles: memoryCustomRoleSource([role_]),
      qualifiers: sources,
    },
  );
}

const row = (legalEntity: string, extra: object = {}) => ({
  id: "r1",
  orgId: "acme",
  legalEntity,
  ...extra,
});

describe("leading qualifier on a custom role", () => {
  it("writes the value onto every own allow of a resource with that field", () => {
    const resolved = resolveCustomRole(policy, entityClerk, {
      qualifiers: known,
    });
    expect(resolved.dropped).toStrictEqual([]);
    const byKey = new Map(
      resolved.grants.map((grant) => [grant.permission.key, grant.qualifier]),
    );
    expect(byKey.get("invoice.read")).toBe("le1");
    expect(byKey.get("invoice.update")).toBe("le1");
    expect(byKey.get("quote.read")).toBe("le1");
    // another field and an unqualified resource are left alone
    expect(byKey.get("shift.read")).toBeUndefined();
    expect(byKey.get("note.read")).toBeUndefined();
  });

  it("evaluates in process: only rows of the leading value are reached", () => {
    const permdock = permdockFor(entityClerk);
    expect(permdock.can(permissions.invoice.read, row("le1"))).toBe(true);
    expect(permdock.can(permissions.invoice.read, row("le2"))).toBe(false);
    expect(permdock.can(permissions.quote.read, row("le2"))).toBe(false);
    expect(permdock.can(permissions.quote.read, row("le1"))).toBe(true);
    expect(
      permdock.can(permissions.shift.read, { id: "s", orgId: "acme" }),
    ).toBe(true);
  });

  it("overrides a qualifier a grant names, so no grant escapes the value", () => {
    const escaping: CustomRole = {
      ...entityClerk,
      grants: [{ permission: "invoice.read", qualifier: "le2" }],
    };
    const permdock = permdockFor(escaping);
    expect(permdock.can(permissions.invoice.read, row("le2"))).toBe(false);
    expect(permdock.can(permissions.invoice.read, row("le1"))).toBe(true);
  });

  it("drops the grants when the value is unknown to the source", () => {
    const resolved = resolveCustomRole(
      policy,
      { ...entityClerk, leading: { field: "legalEntity", value: "le9" } },
      { qualifiers: known },
    );
    expect(
      resolved.grants.some((grant) => grant.permission.key === "invoice.read"),
    ).toBe(false);
    expect(resolved.dropped.map((item) => item.reason)).toContain(
      "unknown-qualifier",
    );
  });

  it("fails closed on a malformed leading qualifier", () => {
    for (const leading of [
      { field: "legalEntity" },
      { field: "", value: "le1" },
      { field: "legalEntity", value: "a@b" },
      "le1",
      null,
    ]) {
      const resolved = resolveCustomRole(
        policy,
        // SAFETY: a deliberately malformed stored value, which the resolver must refuse.
        { ...entityClerk, leading } as unknown as CustomRole,
        { qualifiers: () => true },
      );
      expect(resolved.grants).toStrictEqual([]);
    }
  });

  it("writes the value into the JWT claim, and claims nothing without the policy", () => {
    expect(customRoleClaim([entityClerk], policy)).toStrictEqual({
      "entity-clerk": [
        "invoice.read@le1",
        "invoice.update@le1",
        "quote.read@le1",
        "shift.read",
        "note.read",
      ],
    });
    expect(customRoleClaim([entityClerk])).toStrictEqual({
      "entity-clerk": [],
    });
  });

  it("leaves a role without leading unchanged", () => {
    const plain: CustomRole = {
      tenant: "acme",
      name: "plain",
      grants: [{ permission: "invoice.read", qualifier: "le2" }],
    };
    const resolved = resolveCustomRole(policy, plain, { qualifiers: known });
    expect(resolved.grants[0]?.qualifier).toBe("le2");
  });
});
