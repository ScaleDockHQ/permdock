import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Membership, Principal } from "../../src/index.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import {
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  deny,
  getPermDockSync,
  principal as subjectRef,
  resource,
  role,
} from "../../src/index.ts";
import { grantedKeysFor } from "../../src/keys/index.ts";

const Quote = z.object({ id: z.string(), organization_id: z.string() });
const Profile = z.object({ user_id: z.string() });

const permissions = definePermissions({
  quote: resource(Quote, {
    id: "id",
    actions: ["read", "update", "lock"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  profile: resource(Profile, { actions: ["update"] }),
  organization: resource(z.object({ id: z.string() }), {
    id: "id",
    collection: ["list"],
  }),
});

const options = {
  scopes: { organization: { key: "organization_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role(
      "member",
      [
        allow([permissions.quote.read, permissions.quote.update]),
        deny(permissions.quote.lock),
      ],
      { on: "organization" },
    ),
    role("contact", [allow(permissions.quote.read)], { on: "organization" }),
    role("platform-admin", [allow(permissions.organization.list)]),
  ],
  grants: [
    allow(permissions.profile.update, {
      to: authenticated(),
      where: { user_id: subjectRef.id },
    }),
  ],
} as const;

const policy = definePolicy(permissions, {
  ...options,
  selfData: [
    {
      permissions: [permissions.profile],
      data: (user: Principal) => ({ user_id: user.id }),
    },
  ],
  memberVia: ["staff"],
});

/** The same grants with no `selfData` and no `memberVia`. */
const plain = definePolicy(permissions, options);

const staff = (id: string): Membership => ({
  scope: "organization",
  id,
  roles: ["member"],
  via: "staff",
});

const people = {
  member: {
    id: "u_member",
    tenant: "T",
    memberships: [staff("T"), staff("B")],
  },
  contact: {
    id: "u_contact",
    tenant: "T",
    memberships: [
      { scope: "organization", id: "T", roles: ["contact"], via: "contact" },
    ],
  },
  roleless: {
    id: "u_roleless",
    tenant: "T",
    memberships: [{ scope: "organization", id: "T", roles: [], via: "staff" }],
  },
  unhomed: { id: "u_unhomed", memberships: [staff("T")] },
  admin: { id: "u_admin", roles: ["platform-admin"], memberships: [] },
} satisfies Record<string, Principal>;

describe("permdock.check", () => {
  it("grants in the tenant the call names, not only the active one", () => {
    const permdock = getPermDockSync(policy, people.member);
    expect(
      permdock.check(permissions.quote.update, { tenant: "B" }).outcome,
    ).toBe("granted");
  });

  it("answers no-membership for a tenant the subject is not in", () => {
    const permdock = getPermDockSync(policy, people.member);
    const result = permdock.check(permissions.quote.read, { tenant: "X" });
    expect(result.outcome).toBe("no-membership");
    expect(result.decision.outcome).toBe("denied");
  });

  it("answers denied for a member that lacks the grant", () => {
    const permdock = getPermDockSync(policy, people.roleless);
    expect(
      permdock.check(permissions.quote.read, { tenant: "T" }).outcome,
    ).toBe("denied");
  });

  it("keeps an explicit deny for a member as denied", () => {
    const permdock = getPermDockSync(policy, people.member);
    expect(
      permdock.check(permissions.quote.lock, { tenant: "T" }).outcome,
    ).toBe("denied");
  });

  it("counts only memberships whose via memberVia lists", () => {
    const strict = getPermDockSync(policy, people.contact);
    expect(
      strict.check(permissions.quote.update, { tenant: "T" }).outcome,
    ).toBe("no-membership");
    expect(strict.check(permissions.quote.read, { tenant: "T" }).outcome).toBe(
      "granted",
    );
    const loose = getPermDockSync(plain, people.contact);
    expect(loose.check(permissions.quote.update, { tenant: "T" }).outcome).toBe(
      "denied",
    );
  });

  it("answers no-tenant for a tenant permission with no tenant", () => {
    const permdock = getPermDockSync(policy, people.unhomed);
    expect(permdock.check(permissions.quote.read).outcome).toBe("no-tenant");
    expect(permdock.check(permissions.quote.read, { tenant: "" }).outcome).toBe(
      "no-tenant",
    );
    expect(
      permdock.check(permissions.quote.read, { tenant: null }).outcome,
    ).toBe("no-tenant");
  });

  it("checks a permission only global roles allow without a tenant", () => {
    const admin = getPermDockSync(policy, people.admin);
    expect(admin.check(permissions.organization.list).outcome).toBe("granted");
    expect(
      admin.check(permissions.organization.list, { tenant: "T" }).outcome,
    ).toBe("granted");
    const member = getPermDockSync(policy, people.member);
    expect(
      member.check(permissions.organization.list, { tenant: "T" }).outcome,
    ).toBe("denied");
  });

  it("decides a selfData permission on the subject's own row", () => {
    const permdock = getPermDockSync(policy, people.unhomed);
    expect(permdock.check(permissions.profile.update).outcome).toBe("granted");
    expect(
      permdock.check(permissions.profile.update, {
        data: { user_id: "someone-else" },
        trusted: true,
      }).outcome,
    ).toBe("denied");
    expect(
      getPermDockSync(plain, people.unhomed).check(permissions.profile.update)
        .outcome,
    ).toBe("no-tenant");
  });

  it("validates untrusted data", () => {
    const permdock = getPermDockSync(policy, people.member);
    const result = permdock.check(permissions.quote.update, {
      tenant: "T",
      // SAFETY: a request body, untyped as one arrives.
      data: JSON.parse('{"id":1}') as unknown,
    });
    expect(result.decision.outcome).toBe("denied");
    expect(result.outcome).toBe("denied");
  });

  it("answers anonymous for no principal", () => {
    const permdock = getPermDockSync(policy, null);
    expect(
      permdock.check(permissions.quote.read, { tenant: "T" }).outcome,
    ).toBe("anonymous");
    expect(permdock.check(permissions.profile.update).outcome).toBe(
      "anonymous",
    );
  });

  it("denies, never throws, when a selfData row throws", () => {
    const throwing = definePolicy(permissions, {
      ...options,
      selfData: [
        {
          permissions: [permissions.profile.update],
          data: () => {
            throw new Error("boom");
          },
        },
      ],
    });
    const result = getPermDockSync(throwing, people.member).check(
      permissions.profile.update,
    );
    expect(result.outcome).toBe("denied");
    expect(result.decision.outcome).toBe("denied");
  });

  it("refuses a selfData entry for an undeclared permission", () => {
    expect(() =>
      definePolicy(permissions, {
        ...options,
        selfData: [
          {
            permissions: [
              // SAFETY: a leaf the policy does not declare, which is the point of the test.
              { key: "nope.read", resource: "nope", action: "read" } as never,
            ],
            data: () => ({}),
          },
        ],
      }),
    ).toThrow(/nope\.read/u);
  });

  it("classifies a snapshot-built instance with accessOutcome only", () => {
    const server = getPermDockSync(policy, people.member);
    const client = fromSnapshot(server.snapshot());
    expect(client.check(permissions.quote.read).outcome).toBe("granted");
    expect(client.grantedKeySets()).toStrictEqual({
      sets: [[]],
      tenants: {},
      noTenant: 0,
    });
  });
});

describe("permdock.grantedKeySets", () => {
  it("checks selfData and emits each tenantless decision again on every listing", () => {
    let own = true;
    const live = definePolicy(permissions, {
      ...options,
      selfData: [
        {
          permissions: [permissions.profile.update],
          data: (user: Principal) => ({ user_id: own ? user.id : "other" }),
        },
      ],
    });
    const pd = getPermDockSync(live, people.member);
    const events: unknown[] = [];
    pd.on("decision", (event) => {
      events.push(event);
    });
    const filter = { scope: "organization", tenants: ["B", "T", "B", ""] };
    expect(pd.grantedKeySets(filter)).toStrictEqual({
      noTenant: 0,
      sets: [
        ["profile.update"],
        ["profile.update", "quote.read", "quote.update"],
      ],
      tenants: { B: 1, T: 1 },
    });
    own = false;
    expect(pd.grantedKeySets(filter)).toStrictEqual({
      noTenant: 0,
      sets: [[], ["quote.read", "quote.update"]],
      tenants: { B: 1, T: 1 },
    });
    expect(events).toMatchObject([
      { permission: "profile.update", outcome: "granted" },
      { permission: "organization.list", outcome: "denied" },
      { permission: "profile.update", outcome: "denied" },
      { permission: "organization.list", outcome: "denied" },
    ]);
  });

  it("lists the keys check grants per tenant, each list once", () => {
    const sets = getPermDockSync(policy, people.member).grantedKeySets();
    expect(sets.sets[sets.noTenant]).toStrictEqual(["profile.update"]);
    expect(sets.tenants["T"]).toBe(sets.tenants["B"]);
    expect(grantedKeysFor(sets, "T").keys).toStrictEqual([
      "profile.update",
      "quote.read",
      "quote.update",
    ]);
  });

  it("agrees with check on every key", () => {
    const permdock = getPermDockSync(policy, people.admin);
    const sets = permdock.grantedKeySets({ tenants: ["T"] });
    const granted = grantedKeysFor(sets, "T");
    for (const permission of [
      permissions.quote.read,
      permissions.organization.list,
      permissions.profile.update,
    ]) {
      expect(granted.has(permission)).toBe(
        permdock.check(permission, { tenant: "T" }).outcome === "granted",
      );
    }
  });
});
