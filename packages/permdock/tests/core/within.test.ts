import { describe, expect, it } from "vitest";

import type { PermDock } from "../../src/core/permdock.ts";
import type { Membership } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { snapshotFor } from "../../src/core/snapshot-for.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { decideLeaf, reasonOf } from "../fixtures/decisions.ts";

const permissions = definePermissions({
  invoice: resource({
    id: "id",
    actions: ["read"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
      entity: { field: "legalEntityId", memberOf: "legal_entity" },
      branch: { field: "branchId", memberOf: "branch" },
    },
  }),
});

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organizationId" },
    customer: { key: "customerId", within: "organization" },
    legal_entity: { key: "legalEntityId", within: "organization" },
    branch: { key: "branchId", within: "legal_entity" },
  },
  subject: (user: { readonly id: string } | null) =>
    user === null ? null : { id: user.id },
  roles: [
    role("admin", [allow([permissions.invoice.read])], { on: "organization" }),
    role("accountant", [allow([permissions.invoice.read])], {
      on: "legal_entity",
    }),
    role("clerk", [allow([permissions.invoice.read])], { on: "branch" }),
  ],
});

const accountantOf = (entity: string): Membership => ({
  scope: "legal_entity",
  id: entity,
  within: { organization: "T" },
  roles: ["accountant"],
});
const clerkOf = (entity: string, branch: string): Membership => ({
  scope: "branch",
  id: branch,
  within: { organization: "T", legal_entity: entity },
  roles: ["clerk"],
});
const admin: Membership = { scope: "organization", id: "T", roles: ["admin"] };

function live(memberships: readonly Membership[]): PermDock {
  return getPermDockSync(
    policy,
    { principal: { id: "u1", memberships, tenant: "T" }, context: {} },
    { tenant: "T" },
  );
}

function clientOf(server: PermDock): PermDock {
  const snapshot = server.snapshot();
  if (snapshot instanceof Promise) {
    throw new TypeError("expected JSON snapshot");
  }
  return fromSnapshot(parseSnapshot(JSON.stringify(snapshot)), { tenant: "T" });
}

const read = permissions.invoice.read;

describe("within(scope, id)", () => {
  const server = live([accountantOf("e1")]);
  const sides = [
    ["server", server],
    ["snapshot", clientOf(server)],
  ] as const;

  for (const [label, side] of sides) {
    it(`${label}: an entity-only member passes its entity and fails the rest`, () => {
      expect(side.within("legal_entity", "e1").can(read, undefined)).toBe(true);
      expect(side.within("legal_entity", "e2").can(read, undefined)).toBe(
        false,
      );
      expect(side.can(read, undefined)).toBe(false);
      expect(reasonOf(side.decide(read, undefined))).toBe("scope");
    });

    it(`${label}: a row of the entity passes without a selector, another entity fails`, () => {
      expect(
        side.can(read, { id: "i1", organizationId: "T", legalEntityId: "e1" }),
      ).toBe(true);
      expect(
        side.can(read, { id: "i2", organizationId: "T", legalEntityId: "e2" }),
      ).toBe(false);
    });

    it(`${label}: an undeclared, root or aliased-away scope selects nothing`, () => {
      expect(side.within("nope", "e1").can(read, undefined)).toBe(false);
      expect(side.within("organization", "T").can(read, undefined)).toBe(false);
      expect(side.within("tenant", "T").can(read, undefined)).toBe(false);
      expect(side.within("customer", "e1").can(read, undefined)).toBe(false);
    });

    it(`${label}: the selection does not widen a row of another entity`, () => {
      const selected = side.within("legal_entity", "e1");
      expect(
        selected.can(read, {
          id: "i2",
          organizationId: "T",
          legalEntityId: "e2",
        }),
      ).toBe(false);
      expect(
        selected.can(read, {
          id: "i1",
          organizationId: "T",
          legalEntityId: "e1",
        }),
      ).toBe(true);
    });
  }

  it("an organization admin passes the plain check, not another scope's selection", () => {
    const org = live([admin]);
    for (const side of [org, clientOf(org)]) {
      expect(side.can(read, undefined)).toBe(true);
      expect(side.within("legal_entity", "e1").can(read, undefined)).toBe(
        false,
      );
    }
  });

  it("a membership below the selected scope answers rows of it, not a row-less check", () => {
    const clerk = live([clerkOf("e1", "b1")]);
    for (const side of [clerk, clientOf(clerk)]) {
      const entity = side.within("legal_entity", "e1");
      expect(entity.can(read, undefined)).toBe(false);
      expect(
        entity.can(read, {
          id: "i",
          organizationId: "T",
          legalEntityId: "e1",
          branchId: "b1",
        }),
      ).toBe(true);
      expect(
        side
          .within("legal_entity", "e2")
          .can(read, {
            id: "i",
            organizationId: "T",
            legalEntityId: "e1",
            branchId: "b1",
          }),
      ).toBe(false);
      expect(side.within("branch", "b1").can(read, undefined)).toBe(true);
      expect(side.within("branch", "b2").can(read, undefined)).toBe(false);
    }
  });

  it("takes ancestors from the held membership, never from the arguments", () => {
    const other = live([
      {
        scope: "legal_entity",
        id: "e1",
        within: { organization: "OTHER" },
        roles: ["accountant"],
      },
    ]);
    expect(other.within("legal_entity", "e1").can(read, undefined)).toBe(false);
  });

  it("keeps team(id) as the alias for the second scope", () => {
    const portal = live([
      {
        scope: "customer",
        id: "c1",
        within: { organization: "T" },
        roles: ["accountant"],
      },
    ]);
    expect(portal.team("c1").can(read, undefined)).toBe(false);
    expect(portal.within("customer", "c1").subject).toBe(
      portal.team("c1").subject,
    );
  });

  it("where() narrows to the selected entity", () => {
    const side = live([accountantOf("e1"), accountantOf("e2")]);
    const all = JSON.stringify(side.where(read).condition);
    expect(all).toContain("e1");
    expect(all).toContain("e2");
    const one = JSON.stringify(
      side.within("legal_entity", "e1").where(read).condition,
    );
    expect(one).toContain("e1");
    expect(one).not.toContain("e2");
  });

  it("types the scope against the declared names", () => {
    const side = live([]);
    // @ts-expect-error `region` is not a declared scope
    getPermDockSync(policy, null).within("region", "x");
    expect(side.within("branch", "b1")).toBeDefined();
  });
});

describe("snapshotFor({ within })", () => {
  it("keeps only the memberships inside the instance", () => {
    const subject = {
      principal: {
        id: "u1",
        tenant: "T",
        memberships: [accountantOf("e1"), accountantOf("e2")],
      },
      context: {},
    };
    const narrowed = snapshotFor(policy, subject, {
      tenant: "T",
      within: { scope: "legal_entity", id: "e1" },
    });
    const client = fromSnapshot(parseSnapshot(JSON.stringify(narrowed)), {
      tenant: "T",
    });
    expect(client.within("legal_entity", "e1").can(read, undefined)).toBe(true);
    expect(client.within("legal_entity", "e2").can(read, undefined)).toBe(
      false,
    );
    expect(
      decideLeaf(client, read, {
        id: "i",
        organizationId: "T",
        legalEntityId: "e2",
      }).outcome,
    ).toBe("denied");
  });

  it("a scope the policy does not declare keeps no membership", () => {
    const narrowed = snapshotFor(
      policy,
      {
        principal: { id: "u1", tenant: "T", memberships: [accountantOf("e1")] },
        context: {},
      },
      { tenant: "T", within: { scope: "nope", id: "e1" } },
    );
    const client = fromSnapshot(parseSnapshot(JSON.stringify(narrowed)), {
      tenant: "T",
    });
    expect(client.within("legal_entity", "e1").can(read, undefined)).toBe(
      false,
    );
  });
});
