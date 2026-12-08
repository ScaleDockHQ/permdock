import { describe, expect, it } from "vitest";

import type { SettingsSource } from "../../src/core/interfaces.ts";
import type {
  Invitation,
  InvitationRequest,
  JoinRequest,
} from "../../src/core/invitation.ts";
import type { RoleChange } from "../../src/core/ownership.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import {
  memoryCustomRoleSource,
  memorySettingsSource,
} from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import {
  decideInvitation,
  decideJoin,
  decideRoleChange,
} from "../../src/index.ts";
import { customRoles, personas, policy } from "../fixtures/named-scopes.ts";

const settings = memorySettingsSource({
  T: {
    memberships: {
      verifiedDomains: ["acme.test", "@Acme.Example."],
      defaultRole: "viewer",
      joinByDomain: true,
    },
  },
  B: {
    memberships: { verifiedDomains: ["bravo.test"], restrictInvitations: true },
  },
});

function permdockFor(
  principal: Principal | null,
  source: SettingsSource | null = settings,
): PermDock {
  return getPermDockSync(policy, principal, {
    customRoles: memoryCustomRoleSource(customRoles),
    ...(source === null ? {} : { settings: source }),
  });
}

const inT = (extra: Partial<InvitationRequest> = {}): InvitationRequest => ({
  scope: "organization",
  id: "T",
  invitee: { email: "new@elsewhere.test", via: "staff" },
  roles: ["member"],
  ...extra,
});

type Outcome = { readonly outcome: string; readonly denials?: unknown };

function reasons(decision: Outcome): readonly unknown[] {
  return Array.isArray(decision.denials)
    ? decision.denials.map((denial: { reason: unknown }) => denial.reason)
    : [];
}

function rules(decision: Outcome): readonly unknown[] {
  return Array.isArray(decision.denials)
    ? decision.denials.map(
        (denial: { detail?: { rule?: unknown } }) => denial.detail?.rule,
      )
    : [];
}

const joiner: Principal = { id: "u_join", memberships: [] };

type DomainJoin = Extract<JoinRequest, { readonly tenant: string }>;

describe("decideInvitation: the decideRoleChange cases", () => {
  // Every assign case of the role-change matrix, as one invitation and as the
  // role change it stands for: the two answer with the same reasons.
  const cases: readonly {
    readonly name: string;
    readonly actor: keyof typeof personas;
    readonly request: InvitationRequest;
    readonly expected: readonly string[];
  }[] = [
    {
      name: "an owner invites an owner",
      actor: "owner",
      request: inT({ roles: ["owner"], holders: { owner: 1 } }),
      expected: [],
    },
    {
      name: "an admin cannot invite an owner",
      actor: "admin",
      request: inT({ roles: ["owner"], holders: { owner: 1 } }),
      expected: ["not-assignable-by"],
    },
    {
      name: "an admin invites a viewer",
      actor: "admin",
      request: inT({ roles: ["viewer"] }),
      expected: [],
    },
    {
      name: "a viewer of another tenant invites no one",
      actor: "viewer",
      request: inT({ roles: ["viewer"] }),
      expected: ["not-assignable-by"],
    },
    {
      name: "a staff role stays off a contact membership",
      actor: "owner",
      request: inT({
        roles: ["admin"],
        invitee: { email: "c@elsewhere.test", via: "contact" },
      }),
      expected: ["not-allowed-for-membership"],
    },
    {
      name: "an unknown role",
      actor: "owner",
      request: inT({ roles: ["ghost"] }),
      expected: ["unknown-role"],
    },
    {
      name: "a role held at another scope",
      actor: "owner",
      request: inT({ roles: ["contact"] }),
      expected: ["scope"],
    },
    {
      name: "a membership the identity provider owns",
      actor: "owner",
      request: inT({
        invitee: { id: "u_admin", via: "staff", managedBy: "idp" },
      }),
      expected: ["externally-managed"],
    },
    {
      name: "the inviter's own account",
      actor: "owner",
      request: inT({ invitee: { id: "u_owner", via: "staff" } }),
      expected: ["not-assignable-by"],
    },
    {
      name: "a custom role of the tenant",
      actor: "admin",
      request: inT({ roles: ["mechanic"] }),
      expected: [],
    },
  ];

  it.each(cases)("$name", async ({ actor, request, expected }) => {
    const permdock = permdockFor(personas[actor]);
    const decision = await decideInvitation(permdock, request);
    expect(reasons(decision)).toStrictEqual(expected);
    expect(decision.outcome).toBe(expected.length === 0 ? "granted" : "denied");

    const [first] = request.roles ?? [];
    const name = typeof first === "string" ? first : undefined;
    const change: RoleChange = {
      kind: "assign",
      role: name ?? "",
      scope: request.scope,
      id: request.id,
      target: {
        id: request.invitee.id ?? "u_new",
        roles: [],
        ...(request.invitee.via === undefined
          ? {}
          : { via: request.invitee.via }),
        ...(request.invitee.managedBy === undefined
          ? {}
          : { managedBy: request.invitee.managedBy }),
      },
      ...(name === undefined || request.holders?.[name] === undefined
        ? {}
        : { holders: request.holders[name] }),
    };
    const same = decideRoleChange(permdock, change);
    expect(same.outcome === "denied" ? reasons(same) : []).toStrictEqual(
      expected,
    );
  });

  it("answers the invitation to store, with the resolved scope and tenant", async () => {
    const decision = await decideInvitation(
      permdockFor(personas.owner),
      inT({
        scope: "tenant",
        invitee: { email: "  New.Person@Elsewhere.TEST ", via: "staff" },
        roles: ["member", "member"],
      }),
    );
    expect(decision).toStrictEqual({
      outcome: "granted",
      invitation: {
        scope: "organization",
        id: "T",
        tenant: "T",
        roles: ["member"],
        invitee: { email: "new.person@elsewhere.test", via: "staff" },
        invitedBy: "u_owner",
      },
    });
    expect(Object.isFrozen(decision)).toBe(true);
  });

  it("denies a count rule when the holder count is unknown", async () => {
    const strictOwner = definePolicy(
      definePermissions({ doc: resource({ actions: ["read"] }) }),
      {
        scopes: { org: { key: "org_id" } },
        subject: (user: Principal | null) => user,
        roles: [role("lead", [], { on: "org", max: 1, assigns: ["lead"] })],
      },
    );
    const lead = getPermDockSync(strictOwner, {
      id: "u_lead",
      tenant: "o1",
      memberships: [{ scope: "org", id: "o1", roles: ["lead"] }],
    });
    const request = {
      scope: "org",
      id: "o1",
      invitee: { email: "next@x.test" },
      roles: ["lead"],
    };
    expect(reasons(await decideInvitation(lead, request))).toStrictEqual([
      "max-holders",
    ]);
    expect(
      reasons(
        await decideInvitation(lead, { ...request, holders: { lead: 1 } }),
      ),
    ).toStrictEqual(["max-holders"]);
    expect(
      (await decideInvitation(lead, { ...request, holders: { lead: 0 } }))
        .outcome,
    ).toBe("granted");
  });

  it("checks exclusiveWith against every role the invitation names", async () => {
    const tree = definePermissions({
      payment: resource({
        actions: ["create", "approve"],
        relations: { org: { field: "org_id", memberOf: "org" } },
      }),
    });
    const strict = definePolicy(tree, {
      scopes: { org: { key: "org_id" } },
      subject: (user: Principal | null) => user,
      roles: [
        role("primary", [allow(tree.payment.approve)], {
          on: "org",
          assigns: ["creator", "approver"],
        }),
        role("creator", [allow(tree.payment.create)], {
          on: "org",
          exclusiveWith: ["approver"],
        }),
        role("approver", [allow(tree.payment.approve)], { on: "org" }),
      ],
    });
    const primary = getPermDockSync(strict, {
      id: "u_primary",
      tenant: "o1",
      memberships: [{ scope: "org", id: "o1", roles: ["primary"] }],
    });
    const decision = await decideInvitation(primary, {
      scope: "org",
      id: "o1",
      invitee: { email: "both@x.test" },
      roles: ["creator", "approver"],
    });
    expect(reasons(decision)).toContain("conflicting-role");
    const held = await decideInvitation(primary, {
      scope: "org",
      id: "o1",
      invitee: { id: "u_approver", roles: ["approver"] },
      roles: ["creator"],
    });
    expect(reasons(held)).toStrictEqual(["conflicting-role"]);
  });

  it("invites to a nested instance only through a trusted within", async () => {
    const owner = permdockFor(personas.owner);
    const request: InvitationRequest = {
      scope: "customer",
      id: "A",
      within: { organization: "T" },
      invitee: { email: "portal@customer.test", via: "contact" },
      roles: ["contact"],
    };
    expect(reasons(await decideInvitation(owner, request))).toStrictEqual([
      "no-membership",
    ]);
    const trusted = await decideInvitation(owner, request, { trusted: true });
    expect(trusted).toMatchObject({
      outcome: "granted",
      invitation: {
        scope: "customer",
        id: "A",
        tenant: "T",
        within: { organization: "T" },
        roles: ["contact"],
      },
    });
  });

  it("denies anonymous callers, malformed requests and snapshot instances", async () => {
    expect(
      reasons(await decideInvitation(permdockFor(null), inT())),
    ).toStrictEqual(["anonymous"]);
    const owner = permdockFor(personas.owner);
    const malformed: readonly unknown[] = [
      null,
      {},
      inT({ id: "" }),
      inT({ invitee: {} }),
      inT({ invitee: { email: "not-an-address" } }),
      inT({ invitee: { email: "a@b@" } }),
      inT({ invitee: { id: "" } }),
      inT({ scope: "global" }),
      { ...inT(), roles: "member" },
      { ...inT(), roles: [7] },
    ];
    for (const request of malformed) {
      expect(
        // SAFETY: the malformed requests stand for input a caller passes untyped
        reasons(await decideInvitation(owner, request as InvitationRequest)),
      ).toStrictEqual(["validation"]);
    }
    const client = fromSnapshot(owner.snapshot());
    expect(reasons(await decideInvitation(client, inT()))).toStrictEqual([
      "unsupported",
    ]);
  });

  it("denies an invitation that adds no role", async () => {
    const decision = await decideInvitation(
      permdockFor(personas.owner),
      inT({ invitee: { id: "u_admin", via: "staff", roles: ["member"] } }),
    );
    expect(reasons(decision)).toStrictEqual(["validation"]);
  });
});

describe("decideInvitation: tenant settings", () => {
  it("falls back to the tenant's default role, under the same rules", async () => {
    const admin = await decideInvitation(
      permdockFor(personas.admin),
      inT({ roles: [] }),
    );
    expect(admin).toMatchObject({
      outcome: "granted",
      invitation: { roles: ["viewer"] },
    });
    const { roles: _roles, ...bare } = inT();
    expect(
      await decideInvitation(permdockFor(personas.owner), bare),
    ).toMatchObject({ outcome: "granted", invitation: { roles: ["viewer"] } });
    const ownerDefault = memorySettingsSource({
      T: { memberships: { defaultRole: "owner" } },
    });
    expect(
      reasons(
        await decideInvitation(permdockFor(personas.admin, ownerDefault), {
          ...bare,
          holders: { owner: 1 },
        }),
      ),
    ).toStrictEqual(["not-assignable-by"]);
  });

  it("denies an invitation without a role when the tenant names no default", async () => {
    const { roles: _roles, ...bare } = inT();
    const none = await decideInvitation(
      permdockFor(personas.owner, null),
      bare,
    );
    expect(reasons(none)).toStrictEqual(["membership-policy"]);
    expect(rules(none)).toStrictEqual(["default-role"]);
  });

  it("limits invitations to verified domains when the tenant restricts them", async () => {
    const owner = permdockFor(personas.owner);
    const inB = (invitee: InvitationRequest["invitee"]): InvitationRequest => ({
      scope: "organization",
      id: "B",
      invitee,
      roles: ["viewer"],
    });
    expect(
      (
        await decideInvitation(
          owner,
          inB({ email: "x@BRAVO.test", via: "staff" }),
        )
      ).outcome,
    ).toBe("granted");
    for (const invitee of [
      { email: "x@elsewhere.test", via: "staff" },
      { email: "x@sub.bravo.test", via: "staff" },
      { email: "x@bravo.test.evil.test", via: "staff" },
      { id: "u_known", via: "staff" },
    ]) {
      const decision = await decideInvitation(owner, inB(invitee));
      expect(reasons(decision)).toStrictEqual(["membership-policy"]);
      expect(rules(decision)).toStrictEqual(["domain"]);
    }
  });

  it("denies when the settings source throws", async () => {
    const broken: SettingsSource = {
      settingsFor() {
        throw new Error("down");
      },
    };
    const decision = await decideInvitation(
      permdockFor(personas.owner, broken),
      inT(),
    );
    expect(reasons(decision)).toStrictEqual(["membership-policy"]);
    expect(rules(decision)).toStrictEqual(["unavailable"]);
  });

  it("takes the call's settings before the instance's", async () => {
    const decision = await decideInvitation(
      permdockFor(personas.owner, null),
      inT({ roles: [] }),
      { settings },
    );
    expect(decision).toMatchObject({
      outcome: "granted",
      invitation: { roles: ["viewer"] },
    });
  });
});

describe("decideJoin: by verified domain", () => {
  const byDomain = (extra: Partial<DomainJoin> = {}): DomainJoin => ({
    tenant: "T",
    email: "ada@acme.test",
    emailVerified: true,
    via: "staff",
    ...extra,
  });

  it("grants the tenant's default role to a verified address", async () => {
    const decision = await decideJoin(permdockFor(joiner), byDomain());
    expect(decision).toStrictEqual({
      outcome: "granted",
      membership: {
        scope: "organization",
        id: "T",
        roles: ["viewer"],
        via: "staff",
      },
    });
    expect(
      (
        await decideJoin(
          permdockFor(joiner),
          byDomain({ email: "Ada@ACME.example" }),
        )
      ).outcome,
    ).toBe("granted");
  });

  it("denies an unverified address, another domain and a tenant that takes no joins", async () => {
    const permdock = permdockFor(joiner);
    const cases: readonly (readonly [JoinRequest, string])[] = [
      [byDomain({ emailVerified: false }), "email-unverified"],
      [
        (({ emailVerified: _verified, ...rest }) => rest)(byDomain()),
        "email-unverified",
      ],
      [(({ email: _email, ...rest }) => rest)(byDomain()), "email-unverified"],
      [byDomain({ email: "ada@elsewhere.test" }), "domain"],
      [byDomain({ email: "ada@sub.acme.test" }), "domain"],
      [byDomain({ email: "ada@acme.test@elsewhere.test" }), "domain"],
      [byDomain({ tenant: "B", email: "ada@bravo.test" }), "join-disabled"],
      [byDomain({ tenant: "unknown" }), "join-disabled"],
    ];
    for (const [request, rule] of cases) {
      const decision = await decideJoin(permdock, request);
      expect(reasons(decision)).toStrictEqual(["membership-policy"]);
      expect(rules(decision)).toStrictEqual([rule]);
    }
    const without = await decideJoin(permdockFor(joiner, null), byDomain());
    expect(rules(without)).toStrictEqual(["join-disabled"]);
  });

  it("applies the role rules to the default role", async () => {
    const source = (defaultRole: string): SettingsSource =>
      memorySettingsSource({
        T: {
          memberships: {
            verifiedDomains: ["acme.test"],
            joinByDomain: true,
            defaultRole,
          },
        },
      });
    const join = async (defaultRole: string, extra?: Partial<DomainJoin>) =>
      reasons(
        await decideJoin(
          permdockFor(joiner, source(defaultRole)),
          byDomain(extra),
        ),
      );
    await expect(join("ghost")).resolves.toStrictEqual(["unknown-role"]);
    await expect(join("contact")).resolves.toStrictEqual(["scope"]);
    await expect(join("platform-admin")).resolves.toStrictEqual(["scope"]);
    await expect(join("viewer", { via: "contact" })).resolves.toStrictEqual([
      "not-allowed-for-membership",
    ]);
    await expect(join("mechanic")).resolves.toStrictEqual([]);
    await expect(join("mechanic", { via: "contact" })).resolves.toStrictEqual([
      "not-allowed-for-membership",
    ]);
    const none = await decideJoin(
      permdockFor(
        joiner,
        memorySettingsSource({
          T: {
            memberships: { verifiedDomains: ["acme.test"], joinByDomain: true },
          },
        }),
      ),
      byDomain(),
    );
    expect(rules(none)).toStrictEqual(["default-role"]);
  });

  it("refuses a role no one may hand out and counts holders", async () => {
    const tree = definePermissions({
      doc: resource({
        actions: ["read"],
        relations: { org: { field: "org_id", memberOf: "org" } },
      }),
    });
    const capped = definePolicy(tree, {
      scopes: { org: { key: "org_id" } },
      subject: (user: Principal | null) => user,
      roles: [
        role("seat", [allow(tree.doc.read)], { on: "org", max: 2 }),
        role("sealed", [allow(tree.doc.read)], {
          on: "org",
          assignable: false,
        }),
      ],
    });
    const source = (defaultRole: string): SettingsSource =>
      memorySettingsSource({
        o1: {
          memberships: {
            verifiedDomains: ["acme.test"],
            joinByDomain: true,
            defaultRole,
          },
        },
      });
    const join = async (defaultRole: string, holders?: number) =>
      reasons(
        await decideJoin(
          getPermDockSync(capped, joiner, { settings: source(defaultRole) }),
          {
            tenant: "o1",
            email: "ada@acme.test",
            emailVerified: true,
            ...(holders === undefined ? {} : { holders: { seat: holders } }),
          },
        ),
      );
    await expect(join("sealed")).resolves.toStrictEqual(["not-assignable-by"]);
    await expect(join("seat")).resolves.toStrictEqual(["max-holders"]);
    await expect(join("seat", 2)).resolves.toStrictEqual(["max-holders"]);
    await expect(join("seat", 1)).resolves.toStrictEqual([]);
  });

  it("answers suspended for a principal suspended or disabled in the tenant", async () => {
    for (const list of ["suspendedIn", "disabledIn"] as const) {
      const decision = await decideJoin(
        permdockFor({ ...joiner, [list]: ["T"] }),
        byDomain(),
      );
      expect(reasons(decision)).toStrictEqual(["suspended"]);
    }
  });

  it("keeps the roles the joiner already holds", async () => {
    const decision = await decideJoin(
      permdockFor(joiner),
      byDomain({ roles: ["member"] }),
    );
    expect(decision).toMatchObject({
      outcome: "granted",
      membership: { roles: ["member", "viewer"] },
    });
  });

  it("denies anonymous callers, malformed requests and snapshot instances", async () => {
    expect(
      reasons(await decideJoin(permdockFor(null), byDomain())),
    ).toStrictEqual(["anonymous"]);
    const permdock = permdockFor(joiner);
    const malformed: readonly unknown[] = [
      null,
      {},
      byDomain({ tenant: "" }),
      { ...byDomain(), invitation: {} },
      byDomain({ email: "nope" }),
      { ...byDomain(), roles: "viewer" },
    ];
    for (const request of malformed) {
      expect(
        // SAFETY: the malformed requests stand for input a caller passes untyped
        reasons(await decideJoin(permdock, request as JoinRequest)),
      ).toStrictEqual(["validation"]);
    }
    const client = fromSnapshot(permdockFor(personas.owner).snapshot());
    expect(reasons(await decideJoin(client, byDomain()))).toStrictEqual([
      "unsupported",
    ]);
  });
});

describe("decideJoin: by invitation", () => {
  const invitation: Invitation = {
    scope: "organization",
    id: "T",
    tenant: "T",
    roles: ["member"],
    invitee: { email: "new@elsewhere.test", via: "staff" },
    invitedBy: "u_owner",
  };

  it("accepts the invitation decideInvitation answered", async () => {
    const invited = await decideInvitation(permdockFor(personas.owner), inT());
    expect(invited).toMatchObject({ outcome: "granted", invitation });
    const stored: unknown = JSON.parse(
      JSON.stringify(invited.outcome === "granted" ? invited.invitation : {}),
    );
    const decision = await decideJoin(permdockFor(joiner), {
      // SAFETY: the stored invitation round-trips through JSON as the application's table would hold it
      invitation: stored as Invitation,
      email: "NEW@elsewhere.test",
      emailVerified: true,
    });
    expect(decision).toStrictEqual({
      outcome: "granted",
      membership: {
        scope: "organization",
        id: "T",
        roles: ["member"],
        via: "staff",
        grantedBy: "u_owner",
      },
    });
  });

  it("accepts only for the invited address or principal", async () => {
    const permdock = permdockFor(joiner);
    const other = await decideJoin(permdock, {
      invitation,
      email: "other@elsewhere.test",
      emailVerified: true,
    });
    expect(rules(other)).toStrictEqual(["invitee"]);
    const unverified = await decideJoin(permdock, {
      invitation,
      email: "new@elsewhere.test",
    });
    expect(rules(unverified)).toStrictEqual(["email-unverified"]);
    const byId: Invitation = {
      ...invitation,
      invitee: { id: "u_join", email: "new@elsewhere.test", via: "staff" },
    };
    expect((await decideJoin(permdock, { invitation: byId })).outcome).toBe(
      "granted",
    );
    const stranger = await decideJoin(
      permdockFor({ id: "u_stranger", memberships: [] }),
      { invitation: byId, email: "new@elsewhere.test", emailVerified: true },
    );
    expect(rules(stranger)).toStrictEqual(["invitee"]);
  });

  it("applies the role rules as they stand at the join", async () => {
    const permdock = permdockFor(joiner);
    const accept = async (extra: Partial<Invitation>) =>
      reasons(
        await decideJoin(permdock, {
          invitation: { ...invitation, ...extra },
          email: "new@elsewhere.test",
          emailVerified: true,
        }),
      );
    await expect(accept({ roles: ["ghost"] })).resolves.toStrictEqual([
      "unknown-role",
    ]);
    await expect(
      accept({
        roles: ["admin"],
        invitee: { email: "new@elsewhere.test", via: "contact" },
      }),
    ).resolves.toStrictEqual(["not-allowed-for-membership"]);
    await expect(accept({ roles: ["contact"] })).resolves.toStrictEqual([
      "scope",
    ]);
    await expect(accept({ roles: [] })).resolves.toStrictEqual(["validation"]);
    await expect(accept({ tenant: "B" })).resolves.toStrictEqual([
      "validation",
    ]);
  });

  it("accepts a custom role of a tenant the joiner is not in yet", async () => {
    const invited = await decideInvitation(
      permdockFor(personas.admin),
      inT({ roles: ["mechanic"] }),
    );
    expect(invited.outcome).toBe("granted");
    const decision = await decideJoin(permdockFor(joiner), {
      invitation: { ...invitation, roles: ["mechanic"] },
      email: "new@elsewhere.test",
      emailVerified: true,
    });
    expect(decision).toMatchObject({
      outcome: "granted",
      membership: { roles: ["mechanic"] },
    });
    const elsewhere = await decideJoin(permdockFor(joiner), {
      invitation: { ...invitation, id: "B", tenant: "B", roles: ["mechanic"] },
      email: "new@elsewhere.test",
      emailVerified: true,
    });
    expect(reasons(elsewhere)).toStrictEqual(["membership-policy"]);
    const other = await decideJoin(permdockFor(joiner, null), {
      invitation: { ...invitation, id: "B", tenant: "B", roles: ["mechanic"] },
      email: "new@elsewhere.test",
      emailVerified: true,
    });
    expect(reasons(other)).toStrictEqual(["unknown-role"]);
  });

  it("re-checks the tenant's invitation domains and suspension", async () => {
    const inB: Invitation = { ...invitation, id: "B", tenant: "B" };
    const outside = await decideJoin(permdockFor(joiner), {
      invitation: inB,
      email: "new@elsewhere.test",
      emailVerified: true,
    });
    expect(rules(outside)).toStrictEqual(["domain"]);
    const suspended = await decideJoin(
      permdockFor({ ...joiner, suspendedIn: ["T"] }),
      { invitation, email: "new@elsewhere.test", emailVerified: true },
    );
    expect(reasons(suspended)).toStrictEqual(["suspended"]);
  });

  it("joins a nested instance under the invitation's tenant", async () => {
    const decision = await decideJoin(permdockFor(joiner), {
      invitation: {
        scope: "customer",
        id: "A",
        tenant: "T",
        within: { organization: "T" },
        roles: ["contact"],
        invitee: { id: "u_join", via: "contact" },
        invitedBy: "u_owner",
      },
    });
    expect(decision).toStrictEqual({
      outcome: "granted",
      membership: {
        scope: "customer",
        id: "A",
        within: { organization: "T" },
        roles: ["contact"],
        via: "contact",
        grantedBy: "u_owner",
      },
    });
  });
});
