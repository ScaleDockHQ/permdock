import { Temporal } from "temporal-polyfill";
import { describe, expect, it } from "vitest";

import { customRoleRecord } from "../../src/core/custom-role-record.ts";
import { expandSnapshot } from "../../src/core/snapshot-compact.ts";
import { expandedSnapshotFor } from "../../src/core/snapshot-for.ts";
import {
  getPermDockSync,
  fromSnapshot,
  mayAccess,
  parseSnapshot,
  snapshotFor,
} from "../../src/index.ts";
import {
  alice,
  bob,
  otherProject,
  ownProject,
  permissions,
  policy,
} from "../fixtures/saas.ts";

function assertJson(value: unknown, path = "$"): void {
  if (
    value === null ||
    ["string", "number", "boolean"].includes(typeof value)
  ) {
    return;
  }
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      assertJson(item, `${path}[${index}]`);
    }
    return;
  }
  if (typeof value !== "object") {
    throw new TypeError(`${path} is a ${typeof value}`);
  }
  const proto: unknown = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new TypeError(`${path} is not a plain object`);
  }
  for (const [key, item] of Object.entries(value)) {
    assertJson(item, `${path}.${key}`);
  }
}

describe(snapshotFor, () => {
  it("matches getPermDockSync().snapshot() for the same subject", async () => {
    const permdock = getPermDockSync(policy, alice, { tenant: "acme" });
    // SAFETY: the instance has no signer, so snapshot() returned an unsigned Snapshot.
    const expected = permdock.snapshot() as { readonly issuedAt: string };
    const actual = snapshotFor(policy, alice, {
      tenant: "acme",
      now: Temporal.Instant.from(expected.issuedAt),
      v: 3,
    });
    expect(actual).toStrictEqual(expected);
  });

  it("is plain JSON that survives structuredClone and JSON", () => {
    const snapshot = snapshotFor(policy, alice, {
      tenant: "acme",
      now: Temporal.Instant.fromEpochMilliseconds(100_000),
    });
    assertJson(snapshot);
    expect(structuredClone(snapshot)).toStrictEqual(snapshot);
    const parsed = parseSnapshot(JSON.stringify(snapshot));
    const client = fromSnapshot(parsed);
    expect(client.can(permissions.project.update, otherProject)).toBe(true);
  });

  it("scopes to the requested tenant only when the subject is a member", () => {
    const acme = fromSnapshot(snapshotFor(policy, alice, { tenant: "acme" }));
    const globex = fromSnapshot(
      snapshotFor(policy, alice, { tenant: "globex" }),
    );
    const stranger = snapshotFor(policy, alice, { tenant: "initech" });
    expect(acme.can(permissions.member.invite)).toBe(true);
    expect(globex.can(permissions.member.invite)).toBe(false);
    expect(globex.can(permissions.project.list)).toBe(true);
    expect(stranger.tenants).toStrictEqual([]);
    expect(stranger.subject.principal?.tenant).toBeUndefined();
    expect(fromSnapshot(stranger).can(permissions.project.list)).toBe(false);
  });

  it("evaluates row conditions on the client from the snapshot", () => {
    const client = fromSnapshot(snapshotFor(policy, bob, { tenant: "acme" }));
    expect(client.can(permissions.project.update, ownProject)).toBe(true);
    expect(client.can(permissions.project.update, otherProject)).toBe(false);
    expect(
      client.can(permissions.project.delete, { ...ownProject, archived: true }),
    ).toBe(false);
  });

  it("applies the tenant plans and custom roles passed from a shared cache", () => {
    const free = fromSnapshot(
      snapshotFor(policy, alice, { tenant: "acme", plans: ["free"] }),
    );
    const pro = fromSnapshot(
      snapshotFor(policy, alice, { tenant: "acme", plans: ["pro"] }),
    );
    expect(free.can(permissions.audit.read)).toBe(false);
    expect(pro.can(permissions.audit.read)).toBe(true);

    const lead = {
      id: "lee",
      memberships: [{ scope: "tenant", id: "acme", roles: ["lead"] }],
    };
    const customRoles = [
      { tenant: "acme", name: "lead", includes: ["admin"] },
      { tenant: "globex", name: "lead", includes: ["owner"] },
    ];
    const leadSnapshot = snapshotFor(policy, lead, {
      tenant: "acme",
      customRoles,
    });
    expect(leadSnapshot.custom?.held).toStrictEqual([
      ["lead", 0, expect.stringMatching(/^sha-256:/u)],
    ]);
    expect(fromSnapshot(leadSnapshot).can(permissions.member.invite)).toBe(
      false,
    );
    const withLead = fromSnapshot(leadSnapshot, {
      customRoles: [customRoleRecord(policy, customRoles, "acme")],
    });
    expect(withLead.can(permissions.member.invite)).toBe(true);
    expect(withLead.can(permissions.billing.manage)).toBe(false);
    expect(
      fromSnapshot(snapshotFor(policy, lead, { tenant: "acme" })).can(
        permissions.member.invite,
      ),
    ).toBe(false);
  });

  it("replaces claim memberships in database mode", () => {
    const demoted = fromSnapshot(
      snapshotFor(policy, alice, {
        tenant: "acme",
        memberships: [{ scope: "tenant", id: "acme", roles: ["viewer"] }],
      }),
    );
    expect(demoted.can(permissions.member.invite)).toBe(false);
    expect(demoted.can(permissions.project.list)).toBe(true);
  });

  it("takes the clock from the caller and copies the subject expiry", () => {
    const snapshot = snapshotFor(
      policy,
      {
        principal: { id: "bob", memberships: bob.memberships ?? [] },
        context: {},
        expiresAt: 5000,
      },
      {
        tenant: "acme",
        now: Temporal.Instant.fromEpochMilliseconds(1_234_900),
      },
    );
    expect(snapshot.issuedAt).toBe("1970-01-01T00:20:34.000Z");
    expect(snapshot.expiresAt).toBe("1970-01-01T01:23:20.000Z");
  });

  it("builds an anonymous snapshot for a null user", () => {
    const snapshot = snapshotFor(policy, null, { v: 3 });
    expect(snapshot.subject.principal).toBeNull();
    expect(
      expandSnapshot(snapshot).grants.filter(
        (grant) => grant.effect === "allow",
      ),
    ).toStrictEqual([]);
  });

  it("refuses a wire version it does not write, v 1 and v 2 included", () => {
    // SAFETY: deliberately the dropped versions, which snapshotFor must refuse.
    for (const dropped of [1, 2] as unknown as 3[]) {
      expect(() => snapshotFor(policy, alice, { v: dropped })).toThrow(
        /version 3 only/u,
      );
    }
  });

  it("rejects async mappers instead of returning a promise", () => {
    // SAFETY: deliberately an async context mapper, which snapshotFor must refuse.
    const asyncPolicy = {
      ...policy,
      context: async () => ({}),
    } as unknown as typeof policy;
    expect(() => snapshotFor(asyncPolicy, alice)).toThrow(TypeError);
  });
});

describe(mayAccess, () => {
  it("is false only when declared roles provably lack the permission", () => {
    expect(
      mayAccess(policy, alice, permissions.member.invite, { tenant: "acme" }),
    ).toBe(true);
    expect(
      mayAccess(policy, alice, permissions.member.invite, { tenant: "globex" }),
    ).toBe(false);
    expect(
      mayAccess(policy, bob, permissions.billing.manage, { tenant: "acme" }),
    ).toBe(false);
    expect(mayAccess(policy, null, permissions.project.list)).toBe(false);
  });

  it("is optimistic about row conditions, plans and custom roles", () => {
    expect(
      mayAccess(policy, bob, permissions.project.update, { tenant: "acme" }),
    ).toBe(true);
    expect(
      mayAccess(policy, alice, permissions.audit.read, { tenant: "acme" }),
    ).toBe(true);
    const custom = {
      id: "lee",
      memberships: [{ scope: "tenant", id: "acme", roles: ["lead"] }],
    };
    expect(
      mayAccess(policy, custom, permissions.billing.manage, { tenant: "acme" }),
    ).toBe(true);
  });

  it("is optimistic when the claims carry no memberships (database mode)", () => {
    expect(
      mayAccess(policy, { id: "dana" }, permissions.member.invite, {
        tenant: "acme",
      }),
    ).toBe(true);
  });

  describe("snapshot wire v3", () => {
    it("reads back through JSON as the flat form it was written from", () => {
      const options = { tenant: "acme", tenants: "all" as const };
      const flat = expandedSnapshotFor(policy, alice, options);
      const wire = snapshotFor(policy, alice, {
        ...options,
        now: Temporal.Instant.from(flat.issuedAt),
      });
      const read = expandSnapshot(parseSnapshot(JSON.stringify(wire)));
      expect(JSON.stringify(read.grants)).toBe(JSON.stringify(flat.grants));
      expect(JSON.parse(JSON.stringify(read.assignable))).toStrictEqual(
        JSON.parse(JSON.stringify(flat.assignable)),
      );
      expect(wire.heads.length).toBeLessThanOrEqual(wire.conditions.length);
    });
  });
});
