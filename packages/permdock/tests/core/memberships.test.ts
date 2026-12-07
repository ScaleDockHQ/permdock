import { describe, expect, it } from "vitest";

import type { MembershipSource } from "../../src/core/interfaces.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { plan } from "../../src/core/grantee.ts";
import {
  claimsFirst,
  composeMemberships,
  isExternallyManaged,
  mergeMemberships,
} from "../../src/core/memberships.ts";
import { memoryEntitlementSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync, getPermDock } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { stripeEntitlementSource } from "../../src/core/stripe-entitlements.ts";
import {
  testEntitlementSource,
  testMembershipSource,
} from "../../src/testing/conformance/identity.ts";

const Doc = {
  "~standard": {
    version: 1,
    vendor: "test",
    validate: (value: unknown) => ({ value }),
  },
} as const;

const permissions = definePermissions({
  doc: resource(Doc, {
    id: "id",
    actions: ["read", "delete", "export"],
    relations: { org: { field: "org_id", memberOf: "organization" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { organization: { key: "org_id" } },
  roles: [
    role("owner", [allow([permissions.doc.read, permissions.doc.delete])], {
      on: "organization",
    }),
    role("member", [allow(permissions.doc.read)], { on: "organization" }),
  ],
  grants: [allow(permissions.doc.export, { to: plan("dev-mode") })],
  fresh: [permissions.doc.delete],
  subject: (user: Principal | null) => user,
});

const row = { id: "d1", org_id: "T" };

function source(
  memberships: MembershipSource["membershipsFor"],
  extra: Partial<MembershipSource> = {},
): MembershipSource {
  return { membershipsFor: memberships, ...extra };
}

describe(composeMemberships, () => {
  it("merges duplicate instances and keeps different kinds apart", async () => {
    const composed = composeMemberships([
      source(() => [
        { scope: "organization", id: "T", roles: ["member"], via: "staff" },
      ]),
      source(async () => [
        { scope: "organization", id: "T", roles: ["owner"], via: "staff" },
        { scope: "organization", id: "T", roles: ["member"], via: "contact" },
      ]),
    ]);
    expect(await composed.membershipsFor({ id: "u" }, {})).toStrictEqual([
      {
        scope: "organization",
        id: "T",
        roles: ["member", "owner"],
        via: "staff",
      },
      { scope: "organization", id: "T", roles: ["member"], via: "contact" },
    ]);
  });

  it("lists members across sources and reports the highest version", async () => {
    const composed = composeMemberships([
      source(() => [], {
        list: () => [
          {
            principal: { id: "a" },
            membership: { scope: "organization", id: "T", roles: ["owner"] },
          },
        ],
        version: () => 3,
      }),
      source(() => [], {
        list: async () => [
          {
            principal: { id: "a" },
            membership: { scope: "organization", id: "T", roles: ["member"] },
          },
          {
            principal: { id: "b" },
            membership: { scope: "organization", id: "T", roles: ["member"] },
          },
        ],
        version: async () => 5,
      }),
      source(() => []),
    ]);
    expect(
      await composed.list?.({ scope: "organization", id: "T" }),
    ).toStrictEqual([
      {
        principal: { id: "a" },
        membership: {
          scope: "organization",
          id: "T",
          roles: ["owner", "member"],
        },
      },
      {
        principal: { id: "b" },
        membership: { scope: "organization", id: "T", roles: ["member"] },
      },
    ]);
    expect(await composed.version?.({ id: "a" })).toBe(5);
    expect(composeMemberships([source(() => [])]).list === undefined).toBe(
      true,
    );
  });

  it("accepts an array as memberships and fails closed when one source throws", async () => {
    const permdock = getPermDockSync(
      policy,
      { id: "u", roles: [], tenant: "T" },
      {
        memberships: [
          source(() => [{ scope: "organization", id: "T", roles: ["member"] }]),
          source(() => [{ scope: "organization", id: "T", roles: ["owner"] }]),
        ],
      },
    );
    expect(permdock.subject.principal?.memberships?.[0]?.roles).toStrictEqual([
      "member",
      "owner",
    ]);
    const broken = await getPermDock(
      policy,
      { id: "u", roles: [], tenant: "T" },
      {
        memberships: [
          source(() => [{ scope: "organization", id: "T", roles: ["owner"] }]),
          source(async () => {
            throw new Error("down");
          }),
        ],
      },
    );
    expect(broken.can(permissions.doc.read, row)).toBe(false);
  });

  it("merges plain lists without a source", () => {
    expect(
      mergeMemberships([
        [{ scope: "organization", id: "T", roles: ["a"], expiresAt: 10 }],
        [{ scope: "organization", id: "T", roles: ["b"], expiresAt: 20 }],
      ]),
    ).toHaveLength(2);
  });
});

describe("composeMemberships edge cases", () => {
  it("merges resource memberships and has no version when no source knows one", async () => {
    const onDoc = { on: { resource: "doc", id: "d1" }, roles: ["viewer"] };
    const composed = composeMemberships([
      source(() => [], {
        list: () => [{ principal: { id: "a" }, membership: onDoc }],
        version: () => undefined,
      }),
      source(() => [], {
        list: () => [
          {
            principal: { id: "a" },
            membership: { ...onDoc, roles: ["editor"] },
          },
        ],
        version: () => Number.NaN,
      }),
    ]);
    expect({
      listed: await composed.list?.({ scope: "doc", id: "d1" }),
      version: await composed.version?.({ id: "a" }),
    }).toStrictEqual({
      listed: [
        {
          principal: { id: "a" },
          membership: { ...onDoc, roles: ["viewer", "editor"] },
        },
      ],
      version: undefined,
    });
  });
});

describe(claimsFirst, () => {
  const token: Principal = {
    id: "u",
    roles: [],
    tenant: "T",
    memberships: [{ scope: "organization", id: "T", roles: ["member"] }],
  };

  it("keeps token memberships and reads the source only when truncated", async () => {
    let calls = 0;
    const live = source(() => {
      calls += 1;
      return [{ scope: "organization", id: "T", roles: ["owner"] }];
    });
    const fromToken = getPermDockSync(policy, token, {
      memberships: claimsFirst(live),
    });
    expect(calls).toBe(0);
    expect(fromToken.can(permissions.doc.read, row)).toBe(true);
    const truncated = getPermDockSync(
      policy,
      { ...token, membershipsTruncated: true },
      { memberships: claimsFirst([live]) },
    );
    expect(calls).toBe(1);
    expect(truncated.subject.principal?.memberships?.[0]?.roles).toStrictEqual([
      "owner",
    ]);
  });

  it("denies fresh permissions with stale-credentials until the token catches up", async () => {
    const owner: Principal = {
      ...token,
      memberships: [{ scope: "organization", id: "T", roles: ["owner"] }],
    };
    // SAFETY: owner.memberships is the scoped membership list declared just above.
    const live = source(() => owner.memberships as never);
    const at = (version: number | undefined, current: number) =>
      getPermDockSync(
        policy,
        version === undefined ? owner : { ...owner, authzVersion: version },
        { memberships: claimsFirst(live, { version: () => current }) },
      );
    const stale = at(2, 3);
    expect(stale.subject.stale).toBe(true);
    expect(stale.decide(permissions.doc.delete, row)).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "stale-credentials" }],
    });
    expect(stale.can(permissions.doc.read, row)).toBe(true);
    const snapshot = parseSnapshot(
      JSON.parse(JSON.stringify(stale.snapshot())),
    );
    expect(
      snapshot.grants.some(([permission]) => permission === "doc.delete"),
    ).toBe(false);
    expect(fromSnapshot(snapshot).can(permissions.doc.delete, row)).toBe(false);
    expect(at(3, 3).can(permissions.doc.delete, row)).toBe(true);
    expect(at(undefined, 3).can(permissions.doc.delete, row)).toBe(false);
    const noVersion = getPermDockSync(policy, owner, {
      memberships: claimsFirst(live),
    });
    expect(noVersion.can(permissions.doc.delete, row)).toBe(false);
    const liveOnly = getPermDockSync(
      policy,
      { id: "u", roles: [], tenant: "T" },
      { memberships: live },
    );
    expect(liveOnly.subject.stale).toBeUndefined();
    expect(liveOnly.can(permissions.doc.delete, row)).toBe(true);
  });

  it("re-reads the memberships of a stale token with onStale 'reread'", async () => {
    let calls = 0;
    const live = source(() => {
      calls += 1;
      return [{ scope: "organization", id: "T", roles: ["owner"] }];
    });
    const at = (
      version: number | undefined,
      current: MembershipSource["version"],
    ) =>
      getPermDock(
        policy,
        version === undefined ? token : { ...token, authzVersion: version },
        {
          memberships: claimsFirst(live, {
            version: current,
            onStale: "reread",
          }),
        },
      );
    const fresh = await at(3, () => 3);
    expect(calls).toBe(0);
    expect(fresh.subject.stale).toBeUndefined();
    expect(fresh.can(permissions.doc.delete, row)).toBe(false);
    const behind = await at(2, () => Promise.resolve(3));
    expect(calls).toBe(1);
    expect(behind.subject.stale).toBeUndefined();
    expect(behind.can(permissions.doc.delete, row)).toBe(true);
    const unclaimed = await at(undefined, () => 3);
    expect(calls).toBe(2);
    expect(unclaimed.can(permissions.doc.delete, row)).toBe(true);
    const failing = await at(2, () => {
      throw new Error("down");
    });
    expect(calls).toBe(2);
    expect(failing.subject.stale).toBe(true);
    expect(failing.can(permissions.doc.read, row)).toBe(true);
    expect(failing.decide(permissions.doc.delete, row)).toMatchObject({
      outcome: "denied",
    });
    const rejecting = await at(2, () => Promise.reject(new Error("down")));
    expect(calls).toBe(2);
    expect(rejecting.subject.stale).toBe(true);
    const denyMode = getPermDockSync(
      policy,
      { ...token, authzVersion: 2 },
      { memberships: claimsFirst(live, { version: () => 3 }) },
    );
    expect(calls).toBe(2);
    expect(denyMode.subject.stale).toBe(true);
    expect(claimsFirst(live, { onStale: "reread" }).onStale).toBe("reread");
    expect(claimsFirst(live, { onStale: "deny" }).onStale).toBeUndefined();
  });

  it("rereads a token that names a role the policy does not declare and keeps the actor", async () => {
    let membershipCalls = 0;
    let versionCalls = 0;
    const live = source(
      () => {
        membershipCalls += 1;
        return [{ scope: "organization", id: "T", roles: ["owner"] }];
      },
      {
        version: () => {
          versionCalls += 1;
          return 3;
        },
      },
    );
    const permdock = await getPermDock(
      policy,
      {
        principal: { ...token, roles: ["made-up"], authzVersion: 3 },
        actor: { id: "admin-1", kind: "impersonation" },
        context: {},
      },
      { memberships: claimsFirst(live, { onStale: "reread" }) },
    );
    expect(membershipCalls).toBe(1);
    expect(versionCalls).toBe(1);
    expect(permdock.subject.actor).toStrictEqual({
      id: "admin-1",
      kind: "impersonation",
    });
    expect(permdock.subject.principal?.memberships).toStrictEqual([
      { scope: "organization", id: "T", roles: ["owner"] },
    ]);
  });

  it("marks IdP-owned memberships", () => {
    expect(
      isExternallyManaged({
        scope: "organization",
        id: "T",
        roles: ["member"],
        managedBy: "idp",
      }),
    ).toBe(true);
    expect(
      isExternallyManaged({ scope: "organization", id: "T", roles: ["x"] }),
    ).toBe(false);
  });
});

describe("entitlements and seats", () => {
  it("adds tenant entitlements to plans for the validated active tenant only", async () => {
    const entitlements = memoryEntitlementSource({ T: ["dev-mode"] });
    const member: Principal = {
      id: "u",
      roles: [],
      tenant: "T",
      memberships: [{ scope: "organization", id: "T", roles: ["member"] }],
    };
    const permdock = getPermDockSync(policy, member, { entitlements });
    expect(permdock.subject.principal?.plans).toStrictEqual(["dev-mode"]);
    expect(permdock.can(permissions.doc.export, undefined)).toBe(true);
    const { tenant: _tenant, ...untenanted } = member;
    const outsider = getPermDockSync(
      policy,
      { ...untenanted, memberships: [] },
      { entitlements, tenant: "T" },
    );
    expect(outsider.can(permissions.doc.export, undefined)).toBe(false);
  });

  it("matches plan grantees against seats of memberships in the active tenant", async () => {
    const seated: Principal = {
      id: "u",
      roles: [],
      tenant: "T",
      memberships: [
        {
          scope: "organization",
          id: "T",
          roles: ["member"],
          entitlements: ["dev-mode"],
        },
        { scope: "organization", id: "B", roles: ["member"] },
      ],
    };
    expect(
      getPermDockSync(policy, seated).can(permissions.doc.export, undefined),
    ).toBe(true);
    expect(
      getPermDockSync(policy, seated, { tenant: "B" }).can(
        permissions.doc.export,
        undefined,
      ),
    ).toBe(false);
  });

  it("reads active Stripe entitlements across pages", async () => {
    const calls: unknown[] = [];
    const stripe = {
      entitlements: {
        activeEntitlements: {
          list: async (params: { starting_after?: string }) => {
            calls.push(params);
            return params.starting_after === undefined
              ? {
                  data: [{ id: "ent_1", lookup_key: "dev-mode" }],
                  has_more: true,
                }
              : { data: [{ id: "ent_2", lookup_key: "sso" }], has_more: false };
          },
        },
      },
    };
    const stripeSource = stripeEntitlementSource({
      stripe,
      customer: (tenant) => (tenant === "T" ? "cus_1" : undefined),
    });
    expect(
      await stripeSource.entitlementsFor({ id: "u" }, { tenant: "T" }),
    ).toStrictEqual(["dev-mode", "sso"]);
    expect(calls).toStrictEqual([
      { customer: "cus_1", limit: 100 },
      { customer: "cus_1", limit: 100, starting_after: "ent_1" },
    ]);
    expect(
      await stripeSource.entitlementsFor({ id: "u" }, { tenant: "B" }),
    ).toStrictEqual([]);
    expect(await stripeSource.entitlementsFor({ id: "u" }, {})).toStrictEqual(
      [],
    );
  });
});

describe("conformance runners", () => {
  testEntitlementSource(memoryEntitlementSource({ T: ["dev-mode"] }), {
    principal: { id: "u" },
    tenant: "T",
    expect: ["dev-mode"],
  });
  testMembershipSource(
    composeMemberships([
      {
        membershipsFor: (principal) =>
          principal.id === "u"
            ? [{ scope: "organization", id: "T", roles: ["member"] }]
            : [],
        list: ({ id }) =>
          id === "T"
            ? [
                {
                  principal: { id: "u" },
                  membership: {
                    scope: "organization",
                    id: "T",
                    roles: ["member"],
                  },
                },
              ]
            : [],
        version: () => 1,
      },
    ]),
    { principals: [{ id: "u" }, { id: "v" }], policy },
  );
});

describe("claimsFirst forwarding", () => {
  it("forwards list and version from the inner source", async () => {
    const entry = {
      principal: { id: "a" },
      membership: { scope: "organization", id: "T", roles: ["owner"] },
    };
    const wrapped = claimsFirst(
      source(() => [], { list: () => [entry], version: () => 7 }),
    );
    expect({
      listed: await wrapped.list?.({ scope: "organization", id: "T" }),
      version: await wrapped.version?.({ id: "a" }),
      claimsFirst: wrapped.claimsFirst,
    }).toStrictEqual({ listed: [entry], version: 7, claimsFirst: true });
  });
});
