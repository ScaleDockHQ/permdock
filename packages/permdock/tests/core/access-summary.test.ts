import { describe, expect, it } from "vitest";

import type { MembershipSource } from "../../src/core/interfaces.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { PrincipalSource } from "../../src/core/principal-source.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { lastUsedAt } from "../../src/core/last-used.ts";
import { composeMemberships, claimsFirst } from "../../src/core/memberships.ts";
import {
  accessSummary,
  allow,
  definePermissions,
  definePolicy,
  deny,
  getPermDockSync,
  memoryMembershipSource,
  memoryPrincipalSource,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  billing: resource({
    actions: ["view", "manage", "export"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role(
      "owner",
      [allow([permissions.billing.view, permissions.billing.manage])],
      { on: "tenant", assigns: ["member"] },
    ),
    role(
      "member",
      [allow([permissions.billing.view, permissions.billing.export])],
      { on: "tenant" },
    ),
    role("restricted", [deny(permissions.billing.export)], { on: "tenant" }),
    role("platform", [allow(permissions.billing.manage)]),
  ],
  subject: (person: Principal | null) => person,
});

const USED = 1_700_000_000;

const ann: Principal = {
  id: "ann",
  tenant: "o1",
  memberships: [{ scope: "tenant", id: "o1", roles: ["owner"] }],
};

const ben: Principal = {
  id: "ben",
  roles: ["platform"],
  memberships: [
    { scope: "tenant", id: "o1", roles: ["member", "restricted"] },
    { scope: "tenant", id: "o1", roles: ["owner"], expiresAt: 1 },
    { scope: "tenant", id: "o2", roles: ["owner"] },
  ],
};

const cy: Principal = {
  id: "cy",
  memberships: [{ scope: "tenant", id: "o2", roles: ["member"] }],
};

const dee: Principal = {
  id: "dee",
  suspendedIn: ["o1"],
  memberships: [{ scope: "tenant", id: "o2", roles: ["member"] }],
};

const principals = memoryPrincipalSource({
  principals: [ann, ben, cy, dee],
  display: { ben: { name: "Ben Ito" } },
});

const memberships = memoryMembershipSource(
  {
    ann: ann.memberships ?? [],
    ben: ben.memberships ?? [],
    cy: cy.memberships ?? [],
    dee: dee.memberships ?? [],
  },
  { lastUsed: { o1: { ben: USED, dee: USED + 60 }, o2: { ben: USED + 120 } } },
);

type Sources = {
  readonly principals?: PrincipalSource;
  readonly memberships?: MembershipSource;
};

const sources: Sources = { principals, memberships };

function caller(
  options: Sources = sources,
  principal: Principal | null = ann,
): PermDock {
  return getPermDockSync(policy, principal, options);
}

describe(accessSummary, () => {
  it("lists what a principal holds in the caller's active tenant", async () => {
    const summary = await accessSummary(caller(), "ben");
    expect(summary).toMatchObject({
      principal: "ben",
      tenant: "o1",
      display: { name: "Ben Ito" },
      suspended: false,
      lastUsedAt: new Date(USED * 1000).toISOString(),
    });
    expect(summary?.memberships).toStrictEqual([
      { scope: "tenant", id: "o1", roles: ["member", "restricted"] },
    ]);
    expect(summary?.roles.map((held) => held.key).toSorted()).toStrictEqual([
      "member",
      "platform",
      "restricted",
    ]);
    expect(
      summary?.permissions.map((permission) => permission.key),
    ).toStrictEqual(["billing.view", "billing.manage"]);
    expect(Object.isFrozen(summary)).toBe(true);
    expect(Object.isFrozen(summary?.memberships)).toBe(true);
    expect(Object.isFrozen(summary?.permissions)).toBe(true);
  });

  it("follows the tenant view it is called on", async () => {
    const both: Principal = {
      ...ann,
      memberships: [
        { scope: "tenant", id: "o1", roles: ["owner"] },
        { scope: "tenant", id: "o2", roles: ["owner"] },
      ],
    };
    const source = memoryMembershipSource(
      { ann: both.memberships ?? [], ben: ben.memberships ?? [] },
      { lastUsed: { o1: { ben: USED }, o2: { ben: USED + 120 } } },
    );
    const summary = await accessSummary(
      caller({ principals, memberships: source }, both).tenant("o2"),
      "ben",
    );
    expect(summary).toMatchObject({
      tenant: "o2",
      suspended: false,
      lastUsedAt: new Date((USED + 120) * 1000).toISOString(),
    });
    expect(summary?.memberships).toStrictEqual([
      { scope: "tenant", id: "o2", roles: ["owner"] },
    ]);
    expect(
      summary?.permissions.map((permission) => permission.key),
    ).toStrictEqual(["billing.view", "billing.manage"]);
  });

  it("grants the caller nothing and leaves the caller's instance alone", async () => {
    const member: Principal = {
      id: "eve",
      tenant: "o1",
      memberships: [{ scope: "tenant", id: "o1", roles: ["member"] }],
    };
    const permdock = caller({ principals }, member);
    const summary = await accessSummary(permdock, "ann");
    expect(
      summary?.permissions.map((permission) => permission.key),
    ).toStrictEqual(["billing.view", "billing.manage"]);
    expect(permdock.can(permissions.billing.manage, undefined)).toBe(false);
  });

  it("reports a suspended principal with no roles or permissions", async () => {
    const summary = await accessSummary(caller(), "dee");
    expect(summary).toStrictEqual({
      principal: "dee",
      tenant: "o1",
      memberships: [],
      roles: [],
      permissions: [],
      suspended: true,
      lastUsedAt: new Date((USED + 60) * 1000).toISOString(),
    });
  });

  it("answers null when it cannot read the principal in the tenant", async () => {
    await expect(accessSummary(caller(), "nobody")).resolves.toBeNull();
    await expect(accessSummary(caller(), "")).resolves.toBeNull();
    // A principal with no live membership in the caller's tenant.
    await expect(accessSummary(caller(), "cy")).resolves.toBeNull();
    await expect(
      accessSummary(caller({ memberships }), "ben"),
    ).resolves.toBeNull();
    await expect(
      accessSummary(caller({ principals, memberships }, null), "ben"),
    ).resolves.toBeNull();
    const tenantless: Principal = { id: "root", roles: ["platform"] };
    await expect(
      accessSummary(caller({ principals, memberships }, tenantless), "ben"),
    ).resolves.toBeNull();
    const broken: PrincipalSource = {
      principal: () => {
        throw new Error("directory down");
      },
    };
    await expect(
      accessSummary(caller({ principals: broken }), "ben"),
    ).resolves.toBeNull();
    const snapshot = fromSnapshot(caller().snapshot());
    await expect(accessSummary(snapshot, "ben")).resolves.toBeNull();
  });

  it("answers without a reading when the source has none, throws or answers junk", async () => {
    const plain = memoryMembershipSource({
      ann: ann.memberships ?? [],
      ben: ben.memberships ?? [],
    });
    const without = await accessSummary(
      caller({ principals, memberships: plain }),
      "ben",
    );
    expect(without).not.toBeNull();
    expect(without).not.toHaveProperty("lastUsedAt");
    for (const lastUsed of [
      (): never => {
        throw new Error("usage table down");
      },
      (): ReadonlyMap<string, number> => new Map([["ben", Number.NaN]]),
      (): ReadonlyMap<string, number> => new Map([["ben", -1]]),
      (): ReadonlyMap<string, number> => new Map([["ben", 1e300]]),
      (): ReadonlyMap<string, number> =>
        new Map([["ben", Number.POSITIVE_INFINITY]]),
      // SAFETY: a source written in JavaScript can answer anything; the reader must not trust it.
      (): ReadonlyMap<string, number> => ({}) as ReadonlyMap<string, number>,
    ]) {
      const source: MembershipSource = { ...plain, lastUsed };
      const summary = await accessSummary(
        caller({ principals, memberships: source }),
        "ben",
      );
      expect(summary?.roles.map((held) => held.key)).toContain("member");
      expect(summary).not.toHaveProperty("lastUsedAt");
    }
  });
});

describe(lastUsedAt, () => {
  it("answers only the principals asked, in the tenant asked", async () => {
    const read = await lastUsedAt(memberships, "o1", ["ben", "ann", "ben", ""]);
    expect([...read]).toStrictEqual([
      ["ben", new Date(USED * 1000).toISOString()],
    ]);
    const extra: MembershipSource = {
      membershipsFor: () => [],
      lastUsed: () =>
        new Map([
          ["ben", USED],
          ["mallory", USED],
        ]),
    };
    await expect(lastUsedAt(extra, "o1", ["ben"])).resolves.toStrictEqual(
      new Map([["ben", new Date(USED * 1000).toISOString()]]),
    );
    await expect(lastUsedAt(undefined, "o1", ["ben"])).resolves.toStrictEqual(
      new Map(),
    );
  });

  it("asks 100 principals at a time", async () => {
    const sizes: number[] = [];
    const source: MembershipSource = {
      membershipsFor: () => [],
      lastUsed: ({ principals: asked }) => {
        sizes.push(asked.length);
        return new Map(asked.map((id) => [id, USED]));
      },
    };
    const ids = Array.from({ length: 250 }, (_, index) => `u_${index}`);
    const read = await lastUsedAt(source, "o1", ids);
    expect(read.size).toBe(250);
    expect(sizes).toStrictEqual([100, 100, 50]);
  });

  it("keeps the latest reading of composed sources and passes through claimsFirst", async () => {
    const early: MembershipSource = {
      membershipsFor: () => [],
      lastUsed: () => new Map([["ben", USED]]),
    };
    const late: MembershipSource = {
      membershipsFor: () => [],
      lastUsed: () => Promise.resolve(new Map([["ben", USED + 5]])),
    };
    const none: MembershipSource = { membershipsFor: () => [] };
    const composed = composeMemberships([early, none, late]);
    await expect(lastUsedAt(composed, "o1", ["ben"])).resolves.toStrictEqual(
      new Map([["ben", new Date((USED + 5) * 1000).toISOString()]]),
    );
    expect(composeMemberships([none]).lastUsed).toBeUndefined();
    await expect(
      lastUsedAt(claimsFirst(early), "o1", ["ben"]),
    ).resolves.toStrictEqual(
      new Map([["ben", new Date(USED * 1000).toISOString()]]),
    );
    expect(claimsFirst(none).lastUsed).toBeUndefined();
  });
});
