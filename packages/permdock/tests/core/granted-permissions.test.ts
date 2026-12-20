import { describe, expect, it, vi } from "vitest";

import type { PermDock } from "../../src/core/permdock.ts";
import type { Permission } from "../../src/core/permission-types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { isGlobalPermission } from "../../src/core/granted-permissions.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import {
  allow,
  claimsFirst,
  definePolicy,
  deny,
  listPermissions,
  role,
} from "../../src/index.ts";
import { staffListing } from "../bench/permission-reads.ts";
import {
  customRoles,
  permissions,
  personas,
  policy,
} from "../fixtures/named-scopes.ts";

const permdockFor = (
  principal: Principal,
  options: { readonly tenant?: string } = {},
): PermDock =>
  getPermDockSync(policy, principal, {
    customRoles: memoryCustomRoleSource(customRoles),
    ...options,
  });

const keys = (
  permdock: PermDock,
  options?: Parameters<PermDock["grantedPermissions"]>[0],
): string[] =>
  permdock
    .grantedPermissions(options)
    .map((permission) => permission.key)
    .toSorted();

describe("memberships filter", () => {
  const permdock = permdockFor(personas.staffContact);

  it("returns every membership without a filter", () => {
    expect(permdock.memberships()).toHaveLength(2);
  });

  it("filters by via, an open union that matches staff", () => {
    expect(
      permdock.memberships({ via: "staff" }).map((entry) => entry.id),
    ).toStrictEqual(["T"]);
    expect(
      permdock.memberships({ via: "contact" }).map((entry) => entry.id),
    ).toStrictEqual(["C"]);
    expect(permdock.memberships({ via: "unknown-source" })).toStrictEqual([]);
  });

  it("filters by scope and combines both filters", () => {
    expect(
      permdock.memberships({ scope: "customer" }).map((entry) => entry.id),
    ).toStrictEqual(["C"]);
    expect(
      permdock.memberships({ scope: "customer", via: "staff" }),
    ).toStrictEqual([]);
  });
});

describe(isGlobalPermission, () => {
  it("is true when only global roles allow the key", () => {
    expect(isGlobalPermission(policy, permissions.organization.disable)).toBe(
      true,
    );
    expect(isGlobalPermission(policy, permissions.organization.list)).toBe(
      true,
    );
  });

  it("is false when a scoped role allows the key", () => {
    expect(isGlobalPermission(policy, permissions.quote.read)).toBe(false);
  });

  it("is false for a key no grant allows", () => {
    expect(isGlobalPermission(policy, permissions.quote.accept)).toBe(false);
    expect(isGlobalPermission(policy, permissions.invoice.pay)).toBe(false);
  });
});

describe("grantedPermissions", () => {
  it("lists the keys a viewer holds in the active tenant", () => {
    expect(keys(permdockFor(personas.viewer))).toStrictEqual([
      "asset.read",
      "invoice.read",
      "quote.read",
    ]);
  });

  it("agrees with a type-level can() for every declared permission", () => {
    for (const persona of Object.values(personas)) {
      const permdock = permdockFor(persona);
      const listed = new Set(keys(permdock));
      for (const leaf of [
        ...Object.values(permissions.quote),
        ...Object.values(permissions.invoice),
        ...Object.values(permissions.asset),
        ...Object.values(permissions.organization),
      ]) {
        // SAFETY: every value of these resources is a Permission leaf.
        const permission = leaf as Permission;
        // SAFETY: a rowless check of any leaf is the type-level check under test.
        const granted = permdock.can(permission as never);
        expect(
          listed.has(permission.key),
          `${persona.id} ${permission.key}`,
        ).toBe(granted);
      }
    }
  });

  it("lists nothing for another tenant the caller does not hold", () => {
    expect(keys(permdockFor(personas.owner), { tenant: "Z" })).toStrictEqual(
      [],
    );
  });

  it("lists the permissions of another held tenant", () => {
    const owner = permdockFor(personas.owner);
    expect(keys(owner, { tenant: "B" })).toStrictEqual(keys(owner.tenant("B")));
    expect(keys(owner, { tenant: "B" })).toContain("quote.delete");
  });

  it("lists global permissions with no tenant", () => {
    expect(keys(permdockFor(personas.platformSupport))).toStrictEqual([
      "organization.list",
      "organization.read",
    ]);
  });

  it("drops a permission a custom role denies", () => {
    const mechanic = keys(permdockFor(personas.mechanic));
    expect(mechanic).toContain("asset.update");
    expect(mechanic).not.toContain("asset.delete");
    expect(mechanic).not.toContain("quote.read");
  });

  it("answers each tenant and filter alike when one instance lists them in turn", () => {
    const calls = [
      { tenant: "B", scope: "customer", id: "C" },
      {},
      { tenant: "B" },
      { tenant: "Z" },
      { tenant: "T" },
    ] as const;
    for (const persona of [personas.owner, personas.staffContact]) {
      const reused = permdockFor(persona);
      for (const options of calls) {
        expect(keys(reused, options)).toStrictEqual(
          keys(permdockFor(persona), options),
        );
      }
    }
  });

  it("narrows to one scope instance", () => {
    const staffContact = permdockFor(personas.staffContact);
    expect(
      keys(staffContact, { tenant: "B", scope: "customer", id: "C" }),
    ).toStrictEqual(["asset.read"]);
    expect(
      keys(staffContact, { tenant: "T", scope: "customer", id: "C" }),
    ).toStrictEqual([]);
  });
});

describe("repeated listings", () => {
  it("matches each individual check across overlapping roles and different tenant plans", () => {
    const { build, sets, tenants } = staffListing(12);
    const pd = build();
    const byTenant = sets(pd);
    for (const tenant of tenants) {
      const expected = listPermissions(pd.permissions)
        .filter((leaf) => pd.check(leaf, { tenant }).outcome === "granted")
        .map((leaf) => leaf.key)
        .toSorted();
      expect(byTenant.sets[byTenant.tenants[tenant] ?? -1]).toStrictEqual(
        expected,
      );
    }
  });

  const scope = "organization";
  const on = { on: scope } as const;
  const { quote, asset, invoice } = permissions;
  const scopes = {
    organization: { key: "organization_id" },
    customer: { key: "customer_id", within: scope },
  } as const;
  const mixed = definePolicy(permissions, {
    scopes,
    subject: (user: Principal) => user,
    fresh: [quote.update],
    roles: [
      role("writer", [allow([quote.update, asset.read])], on),
      role("reader", [allow([asset.read, quote.update, invoice.read])], on),
      role("operator", [allow(quote.read)]),
      role("limited", [deny(quote.read), deny(invoice.read)], on),
      role("customer", [allow(quote.delete)], { on: "customer" }),
    ],
  });
  const principal: Principal = {
    id: "mixed",
    authzVersion: 1,
    roles: ["operator"],
    tenant: "A",
    memberships: [
      { scope, id: "A", roles: ["writer"] },
      { scope, id: "B", roles: ["reader", "limited"] },
      { scope, id: "C", roles: ["reader"] },
      {
        scope: "customer",
        id: "X",
        roles: ["customer"],
        within: { organization: "B" },
      },
    ],
  };
  const current = {
    memberships: claimsFirst(
      { membershipsFor: () => [] },
      { version: () => 1 },
    ),
  };

  it("orders by first filtered allow across tenants and retains local denies of shared keys", () => {
    const pd = getPermDockSync(mixed, principal, current);
    expect(pd.grantedPermissions({ tenant: "B", scope })).toStrictEqual([
      quote.update,
      asset.read,
    ]);
    expect(
      pd.grantedPermissions({ tenant: "B", scope, id: "B" }),
    ).toStrictEqual([asset.read, quote.update]);
    expect(
      pd.grantedPermissions({ tenant: "B", scope: "customer", id: "X" }),
    ).toStrictEqual([quote.read, quote.delete]);
    expect(pd.grantedPermissions({ tenant: "Z", scope })).toStrictEqual([
      quote.read,
    ]);
    expect(pd.grantedPermissions({ tenant: "C", scope })).toStrictEqual([
      quote.update,
      asset.read,
      invoice.read,
      quote.read,
    ]);
    expect(pd.grantedPermissions({ tenant: "B", scope })).toStrictEqual([
      quote.update,
      asset.read,
    ]);
  });

  it("keeps actor ceilings and stale subjects separate from the same principal's grants", () => {
    const actor = getPermDockSync(mixed, principal, {
      ...current,
      actor: { kind: "agent", id: "helper" },
      delegation: { scopes: [asset.read.scope] },
    });
    const stale = getPermDockSync(
      mixed,
      { ...principal, authzVersion: 0 },
      current,
    );
    const fresh = getPermDockSync(mixed, principal, current);
    for (const pd of [actor, stale, fresh]) {
      pd.grantedKeySets({ scope });
    }
    expect(keys(actor, { scope })).toStrictEqual([asset.read.key]);
    expect(keys(stale, { scope })).toStrictEqual([
      asset.read.key,
      quote.read.key,
    ]);
    expect(keys(fresh, { scope })).toStrictEqual([
      asset.read.key,
      quote.read.key,
      quote.update.key,
    ]);
  });

  it("rechecks grant validity, timed denies and membership expiry on the same instance", () => {
    const today = Date.parse("2030-01-01T00:00:00Z");
    const clock = vi.spyOn(Date, "now").mockReturnValue(today);
    try {
      const tomorrow = "2030-01-02T00:00:00Z";
      const timed = definePolicy(permissions, {
        scopes,
        subject: (user: Principal) => user,
        roles: [
          role(
            "reader",
            [
              allow(quote.read, { validFrom: tomorrow }),
              allow(quote.update, { validUntil: tomorrow }),
              allow(asset.read),
              deny(asset.read, { validUntil: tomorrow }),
            ],
            on,
          ),
        ],
      });
      const pd = getPermDockSync(timed, {
        id: "reader",
        memberships: ["A", "B"].map((id) => ({
          id,
          scope,
          roles: ["reader"],
          expiresAt: today / 1000 + 172_800,
        })),
      });
      const list = () => pd.grantedKeySets({ scope, tenants: ["B", "A"] });
      expect(list().sets).toStrictEqual([[], [quote.update.key]]);
      clock.mockReturnValue(Date.parse(tomorrow));
      expect(list().sets).toStrictEqual([[], [asset.read.key, quote.read.key]]);
      clock.mockReturnValue(today + 172_800_000);
      expect(list()).toStrictEqual({
        noTenant: 0,
        tenants: { B: 0, A: 0 },
        sets: [[]],
      });
    } finally {
      clock.mockRestore();
    }
  });
});

describe("grantedPermissionSets", () => {
  const setKeys = (
    permdock: PermDock,
    tenant: string,
    options?: Parameters<PermDock["grantedPermissionSets"]>[0],
  ): string[] | undefined => {
    const { sets, tenants } = permdock.grantedPermissionSets(options);
    const index = tenants[tenant];
    return index === undefined
      ? undefined
      : sets[index]?.map((permission) => permission.key);
  };

  it("stores one set for tenants that hold the same permissions", () => {
    const owner = permdockFor(personas.owner);
    const { sets, tenants } = owner.grantedPermissionSets();
    expect(tenants).toStrictEqual({ T: 0, B: 0 });
    expect(sets).toHaveLength(1);
    expect(sets[0]?.map((permission) => permission.key)).toStrictEqual(
      keys(owner, { tenant: "T" }),
    );
  });

  it("lists for every tenant what grantedPermissions lists there, ordered by key", () => {
    for (const persona of Object.values(personas)) {
      const permdock = permdockFor(persona);
      const { sets, tenants } = permdock.grantedPermissionSets();
      expect(Object.keys(tenants)).toStrictEqual([...permdock.tenants()]);
      expect(new Set(Object.values(tenants)).size).toBe(sets.length);
      for (const tenant of permdock.tenants()) {
        expect(
          setKeys(permdock, tenant),
          `${persona.id} ${tenant}`,
        ).toStrictEqual(keys(permdock, { tenant }));
      }
    }
  });

  it("stores two sets for tenants that differ", () => {
    const staffContact = permdockFor(personas.staffContact);
    const { sets, tenants } = staffContact.grantedPermissionSets({
      tenants: ["T", "B"],
    });
    expect(tenants).toStrictEqual({ T: 0, B: 1 });
    expect(sets).toHaveLength(2);
  });

  it("lists the tenants asked for, with an empty set for one the subject does not hold", () => {
    const owner = permdockFor(personas.owner);
    const { sets, tenants } = owner.grantedPermissionSets({
      tenants: ["Z", "B", "B"],
    });
    expect(tenants).toStrictEqual({ Z: 0, B: 1 });
    expect(sets[0]).toStrictEqual([]);
    expect(sets[1]?.map((permission) => permission.key)).toStrictEqual(
      keys(owner, { tenant: "B" }),
    );
  });

  it("narrows to the memberships of one scope", () => {
    const staffContact = permdockFor(personas.staffContact);
    expect(setKeys(staffContact, "B", { scope: "customer" })).toStrictEqual(
      keys(staffContact, { tenant: "B", scope: "customer" }),
    );
    expect(setKeys(staffContact, "B", { scope: "organization" })).toStrictEqual(
      keys(staffContact, { tenant: "B", scope: "organization" }),
    );
  });

  it("holds permission leaves, frozen, and a tenant id as an own property", () => {
    const owner = permdockFor(personas.owner);
    const answer = owner.grantedPermissionSets({
      tenants: ["T", "__proto__", "constructor"],
    });
    expect(Object.isFrozen(answer)).toBe(true);
    expect(Object.isFrozen(answer.sets)).toBe(true);
    expect(Object.isFrozen(answer.sets[0])).toBe(true);
    expect(Object.isFrozen(answer.tenants)).toBe(true);
    expect(answer.sets[0]).toContain(permissions.quote.read);
    expect(Object.keys(answer.tenants)).toStrictEqual([
      "T",
      "__proto__",
      "constructor",
    ]);
    expect(Object.hasOwn(answer.tenants, "__proto__")).toBe(true);
  });

  it("is empty for a subject with no tenant and for a snapshot-built instance", () => {
    expect(
      permdockFor(personas.platformSupport).grantedPermissionSets(),
    ).toStrictEqual({ sets: [], tenants: {} });
    const owner = permdockFor(personas.owner);
    const fromWire = fromSnapshot(owner.snapshot());
    expect(fromWire.grantedPermissionSets()).toStrictEqual({
      sets: [],
      tenants: {},
    });
  });
});
