import { describe, expect, it } from "vitest";

import type { RoleChange } from "../../src/core/ownership.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { decideRoleChange } from "../../src/index.ts";
import {
  customRoles,
  documents,
  permissions,
  personas,
  policy,
} from "../fixtures/named-scopes.ts";

async function permdockFor(
  principal: Principal,
  tenant?: string,
): Promise<PermDock> {
  return getPermDockSync(policy, principal, {
    customRoles: memoryCustomRoleSource(customRoles),
    ...(tenant === undefined ? {} : { tenant }),
  });
}

type NamedChange = Extract<RoleChange, { readonly id: string }>;

const staffTarget = { id: "u_new", via: "staff", roles: [] };

function reasons(decision: ReturnType<typeof decideRoleChange>) {
  return decision.outcome === "denied"
    ? decision.denials.map((denial) => denial.reason)
    : [];
}

describe("ownership: role options", () => {
  const tree = definePermissions({
    doc: resource({
      actions: ["read"],
      relations: { org: { field: "org_id", memberOf: "org" } },
    }),
  });
  const scopes = { org: { key: "org_id" } } as const;
  const subject = (user: Principal | null) => user;

  it("rejects holder counts on a role without a named scope", () => {
    expect(() => role("root", [allow(tree.doc.read)], { min: 1 })).toThrow(
      /need on: '<scope>'/u,
    );
    expect(() =>
      role("root", [allow(tree.doc.read)], { transferOnly: true }),
    ).toThrow(/need on: '<scope>'/u);
  });

  it("rejects malformed counts and lists", () => {
    expect(() => role("owner", [], { on: "org", min: 2, max: 1 })).toThrow(
      /min must not exceed max/u,
    );
    expect(() => role("owner", [], { on: "org", max: 0 })).toThrow(
      /max must be at least 1/u,
    );
    expect(() => role("owner", [], { on: "org", min: 1.5 })).toThrow(
      /whole number/u,
    );
    expect(() =>
      role("owner", [], { on: "org", assigns: ["__proto__"] }),
    ).toThrow(/list of names/u);
  });

  it("rejects an assigns entry naming an undeclared role", () => {
    expect(() =>
      definePolicy(tree, {
        scopes,
        subject,
        roles: [role("owner", [], { on: "org", assigns: ["ghost"] })],
      }),
    ).toThrow(/undeclared role 'ghost'/u);
  });

  it("keeps the options on the binding", () => {
    const owner = role("owner", [allow(tree.doc.read)], {
      on: "org",
      min: 1,
      max: 3,
      transferOnly: true,
      assigns: ["owner"],
      for: ["staff"],
      meta: { audience: "staff" },
    });
    expect(owner).toMatchObject({
      min: 1,
      max: 3,
      transferOnly: true,
      assigns: ["owner"],
      for: ["staff"],
      meta: { audience: "staff" },
    });
    expect(() => role("owner", [], { on: "org", min: 0 })).not.toThrow();
  });
});

describe("ownership: membership kinds", () => {
  it("drops a staff role held through a contact membership", async () => {
    const permdock = await permdockFor({
      id: "u_sneaky",
      tenant: "T",
      memberships: [
        { scope: "organization", id: "T", roles: ["admin"], via: "contact" },
      ],
    });
    expect(permdock.can(permissions.quote.read, documents[0])).toBe(false);
    expect(permdock.memberships()[0]?.roles).toStrictEqual([]);
    expect(permdock.heldRoles()).toStrictEqual([]);
  });

  it("drops a role with for when the membership names no kind", async () => {
    const permdock = await permdockFor({
      id: "u_bare",
      tenant: "T",
      memberships: [{ scope: "organization", id: "T", roles: ["owner"] }],
    });
    expect(permdock.can(permissions.quote.read, documents[0])).toBe(false);
  });

  it("drops the contact role on a staff membership", async () => {
    const permdock = await permdockFor({
      id: "u_staff",
      tenant: "T",
      memberships: [
        {
          scope: "customer",
          id: "A",
          within: { organization: "T" },
          roles: ["contact"],
          via: "staff",
        },
      ],
    });
    expect(permdock.can(permissions.quote.read, documents[0])).toBe(false);
  });

  it("applies kinds to a simulated preview", async () => {
    const owner = await permdockFor(personas.owner);
    const preview = owner.simulate({
      memberships: [
        { scope: "organization", id: "T", roles: ["owner"], via: "guest" },
      ],
    });
    expect(preview.can(permissions.quote.read, documents[0])).toBe(false);
  });

  it("drops a resource role held through a kind its for omits", async () => {
    const tree = definePermissions({ folder: resource({ actions: ["read"] }) });
    const shared = definePolicy(tree, {
      subject: (user: Principal | null) => user,
      roles: [
        role("editor", [allow(tree.folder.read)], {
          on: tree.folder,
          for: ["staff"],
        }),
      ],
    });
    const holding = (via?: string) =>
      getPermDockSync(shared, {
        id: "u_1",
        memberships: [
          {
            on: { resource: "folder", id: "f_1" },
            roles: ["editor"],
            ...(via === undefined ? {} : { via }),
          },
        ],
      });
    const row = { id: "f_1" };
    expect(holding("staff").can(tree.folder.read, row)).toBe(true);
    expect(holding("link").can(tree.folder.read, row)).toBe(false);
    expect(holding().can(tree.folder.read, row)).toBe(false);
  });
});

describe("ownership: decideRoleChange (owner and self-change rules)", () => {
  const inT = (change: Partial<NamedChange>): RoleChange => ({
    kind: "assign",
    role: "member",
    scope: "organization",
    id: "T",
    target: staffTarget,
    holders: 1,
    ...change,
  });

  it("lets an owner assign owner and denies an admin", async () => {
    const owner = await permdockFor(personas.owner);
    const admin = await permdockFor(personas.admin);
    const change = inT({ role: "owner" });
    expect(decideRoleChange(owner, change)).toMatchObject({
      outcome: "granted",
      role: "owner",
    });
    expect(reasons(decideRoleChange(admin, change))).toStrictEqual([
      "not-assignable-by",
    ]);
    expect(decideRoleChange(admin, inT({ role: "viewer" }))).toMatchObject({
      outcome: "granted",
      role: "admin",
    });
  });

  it("offers an admin only the roles its assigns lists, in rank order", async () => {
    const owner = await permdockFor(personas.owner);
    const admin = await permdockFor(personas.admin);
    expect(owner.assignableRoles().map((leaf) => leaf.key)).toStrictEqual([
      "owner",
      "admin",
      "member",
      "viewer",
      "contact",
      "mechanic",
    ]);
    expect(admin.assignableRoles().map((leaf) => leaf.key)).toStrictEqual([
      "member",
      "viewer",
      "contact",
      "mechanic",
    ]);
  });

  it("keeps the last owner and allows removing one of two", async () => {
    const owner = await permdockFor(personas.owner);
    const other = { id: "u_other", via: "staff", roles: ["owner"] };
    expect(
      reasons(
        decideRoleChange(
          owner,
          inT({ kind: "revoke", role: "owner", target: other, holders: 1 }),
        ),
      ),
    ).toStrictEqual(["last-holder"]);
    expect(
      decideRoleChange(
        owner,
        inT({ kind: "revoke", role: "owner", target: other, holders: 2 }),
      ).outcome,
    ).toBe("granted");
  });

  it("denies a count rule when the holder count is unknown", async () => {
    const owner = await permdockFor(personas.owner);
    const decision = decideRoleChange(owner, {
      kind: "revoke",
      role: "owner",
      scope: "organization",
      id: "T",
      target: { id: "u_other", via: "staff", roles: ["owner"] },
    });
    expect(decision).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "last-holder", detail: { holders: null } }],
    });
  });

  it("refuses self-demotion and passes a transfer", async () => {
    const owner = await permdockFor(personas.owner);
    const admin = await permdockFor(personas.admin);
    const self = { id: "u_owner", via: "staff", roles: ["owner"] };
    expect(
      reasons(
        decideRoleChange(
          owner,
          inT({ kind: "revoke", role: "owner", target: self, holders: 2 }),
        ),
      ),
    ).toStrictEqual(["self-demotion"]);
    const transfer = inT({
      kind: "transfer",
      role: "owner",
      target: { id: "u_admin", via: "staff", roles: ["admin"] },
    });
    expect(decideRoleChange(owner, transfer)).toMatchObject({
      outcome: "granted",
      role: "owner",
    });
    expect(
      reasons(decideRoleChange(admin, { ...transfer, target: staffTarget })),
    ).toStrictEqual(["not-assignable-by"]);
  });

  it("refuses to change a membership the identity provider owns", async () => {
    const owner = await permdockFor(personas.owner);
    const managed = {
      id: "u_admin",
      via: "staff",
      roles: ["member"],
      managedBy: "idp",
    } as const;
    expect(
      decideRoleChange(
        owner,
        inT({ kind: "assign", role: "admin", target: managed }),
      ),
    ).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "externally-managed" }],
    });
    expect(
      reasons(
        decideRoleChange(
          owner,
          inT({ kind: "revoke", role: "member", target: managed, holders: 3 }),
        ),
      ),
    ).toStrictEqual(["externally-managed"]);
  });

  it("keeps the contact role off staff memberships and admin off contacts", async () => {
    const owner = await permdockFor(personas.owner);
    const contact = decideRoleChange(
      owner,
      {
        kind: "assign",
        role: "contact",
        scope: "customer",
        id: "A",
        within: { organization: "T" },
        target: staffTarget,
      },
      { trusted: true },
    );
    expect(reasons(contact)).toStrictEqual(["not-allowed-for-membership"]);
    const admin = decideRoleChange(
      owner,
      inT({ role: "admin", target: { id: "u_c", via: "contact", roles: [] } }),
    );
    expect(reasons(admin)).toStrictEqual(["not-allowed-for-membership"]);
  });

  it("keeps a custom role off the membership kinds its included roles exclude", async () => {
    const owner = await permdockFor(personas.owner);
    expect(decideRoleChange(owner, inT({ role: "mechanic" }))).toMatchObject({
      outcome: "granted",
    });
    const contact = decideRoleChange(
      owner,
      inT({
        role: "mechanic",
        target: { id: "u_c", via: "contact", roles: [] },
      }),
    );
    expect(contact).toMatchObject({
      denials: [
        {
          reason: "not-allowed-for-membership",
          detail: { via: "contact", for: ["staff"] },
        },
      ],
    });
  });

  it("lets an organization admin assign a customer role through a trusted within", async () => {
    const admin = await permdockFor(personas.admin);
    const change: RoleChange = {
      kind: "assign",
      role: roles().contact,
      scope: "customer",
      id: "A",
      within: { organization: "T" },
      target: { id: "u_c", via: "contact", roles: [] },
    };
    expect(decideRoleChange(admin, change, { trusted: true })).toMatchObject({
      outcome: "granted",
      role: "admin",
    });
    const { within: _, ...bare } = change;
    expect(
      reasons(decideRoleChange(admin, bare, { trusted: true })),
    ).toStrictEqual(["no-membership"]);
  });

  it("does not take a nested instance tenant from an untrusted within", async () => {
    const admin = await permdockFor(personas.admin);
    const assign: RoleChange = {
      kind: "assign",
      role: "contact",
      scope: "customer",
      id: "C",
      within: { organization: "T" },
      target: { id: "u_c", via: "contact", roles: [] },
    };
    expect(reasons(decideRoleChange(admin, assign))).toStrictEqual([
      "no-membership",
    ]);
    expect(
      reasons(
        decideRoleChange(admin, {
          ...assign,
          kind: "revoke",
          target: { id: "u_staff_contact", via: "contact", roles: ["contact"] },
        }),
      ),
    ).toStrictEqual(["no-membership"]);
  });

  it("denies anonymous callers, unknown roles and the wrong scope", async () => {
    const anonymous = getPermDockSync(policy, null);
    const owner = await permdockFor(personas.owner);
    expect(reasons(decideRoleChange(anonymous, inT({})))).toStrictEqual([
      "anonymous",
    ]);
    expect(
      reasons(decideRoleChange(owner, inT({ role: "ghost" }))),
    ).toStrictEqual(["unknown-role"]);
    expect(
      reasons(decideRoleChange(owner, inT({ role: "contact" }))),
    ).toStrictEqual(["scope"]);
    expect(
      reasons(decideRoleChange(owner, { ...inT({}), target: { id: "" } })),
    ).toStrictEqual(["validation"]);
  });

  it("is a server decision: the snapshot client denies it", async () => {
    const owner = await permdockFor(personas.owner);
    const snapshot = owner.snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("expected an unsigned snapshot");
    }
    expect(
      reasons(decideRoleChange(fromSnapshot(snapshot), inT({}))),
    ).toStrictEqual(["unsupported"]);
  });
});

function roles() {
  return policy.vocabulary.roles;
}

describe("ownership: max, transferOnly and exclusiveWith", () => {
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
        min: 1,
        max: 1,
        transferOnly: true,
        assigns: ["primary", "creator", "approver"],
      }),
      role("creator", [allow(tree.payment.create)], {
        on: "org",
        exclusiveWith: ["approver"],
      }),
      role("approver", [allow(tree.payment.approve)], { on: "org" }),
    ],
  });
  const primary: Principal = {
    id: "u_primary",
    tenant: "o1",
    memberships: [{ scope: "org", id: "o1", roles: ["primary"] }],
  };
  const change = (extra: Partial<NamedChange>): RoleChange => ({
    kind: "assign",
    role: "primary",
    scope: "org",
    id: "o1",
    target: { id: "u_next", roles: [] },
    holders: 1,
    ...extra,
  });

  it("caps holders and only moves a transfer-only role by transfer", async () => {
    const permdock = getPermDockSync(strict, primary);
    expect(reasons(decideRoleChange(permdock, change({})))).toStrictEqual([
      "max-holders",
      "transfer-only",
    ]);
    expect(decideRoleChange(permdock, change({ holders: 0 })).outcome).toBe(
      "granted",
    );
    expect(
      decideRoleChange(permdock, change({ kind: "transfer" })).outcome,
    ).toBe("granted");
  });

  it.each([
    {
      name: "an assignment of a capped role",
      extra: {},
      reason: "max-holders",
    },
    {
      name: "a transfer of a transfer-only role",
      extra: { kind: "transfer", target: { id: "u_next", roles: ["primary"] } },
      reason: "last-holder",
    },
  ] as const)(
    "fails closed on $name with an unknown holder count",
    async ({ extra, reason }) => {
      const permdock = getPermDockSync(strict, primary);
      const decision = decideRoleChange(
        permdock,
        change({ ...extra, holders: Number.NaN }),
      );
      expect(reasons(decision)).toStrictEqual([reason]);
    },
  );

  it("refuses a self transfer and counts nothing for a revoke of an unheld role", async () => {
    const permdock = getPermDockSync(strict, primary);
    expect({
      transfer: reasons(
        decideRoleChange(
          permdock,
          change({ kind: "transfer", target: { id: "u_primary", roles: [] } }),
        ),
      ),
      revoke: decideRoleChange(
        permdock,
        change({
          kind: "revoke",
          target: { id: "u_next", roles: ["creator"] },
          holders: 1,
        }),
      ).outcome,
    }).toStrictEqual({ transfer: ["self-demotion"], revoke: "granted" });
  });

  it("refuses a role the target cannot hold alongside one it has", async () => {
    const permdock = getPermDockSync(strict, primary);
    const decision = decideRoleChange(
      permdock,
      change({ role: "approver", target: { id: "u_c", roles: ["creator"] } }),
    );
    expect(decision).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "conflicting-role", detail: { with: ["creator"] } }],
    });
  });
});

describe("ownership: rank and audiences", () => {
  it("orders held roles by the assigns graph", async () => {
    const permdock = await permdockFor({
      id: "u_both",
      tenant: "T",
      memberships: [
        {
          scope: "organization",
          id: "T",
          roles: ["viewer", "owner"],
          via: "staff",
        },
      ],
    });
    expect(permdock.heldRoles().map((leaf) => leaf.key)).toStrictEqual([
      "owner",
      "viewer",
    ]);
  });

  it("narrows held roles to one scope and instance", async () => {
    const permdock = await permdockFor(personas.staffContact);
    expect(
      permdock.heldRoles({ scope: "customer" }).map((leaf) => leaf.key),
    ).toStrictEqual(["contact"]);
    expect(
      permdock
        .heldRoles({ scope: "organization", id: "B" })
        .map((leaf) => leaf.key),
    ).toStrictEqual([]);
    expect(permdock.heldRoles({ scope: "nowhere" })).toStrictEqual([]);
  });

  it("lists the audiences of the active tenant, in the snapshot too", async () => {
    const inT = await permdockFor(personas.staffContact);
    const inB = inT.tenant("B");
    expect(inT.audiences()).toStrictEqual(["staff"]);
    expect(inB.audiences()).toStrictEqual(["portal"]);
    expect(
      (await permdockFor(personas.platformAdmin)).audiences(),
    ).toStrictEqual(["platform"]);
    const snapshot = inB.snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("expected an unsigned snapshot");
    }
    expect(snapshot.audiences).toStrictEqual(["portal"]);
    expect(fromSnapshot(snapshot).audiences()).toStrictEqual(["portal"]);
    const bare = (await permdockFor(personas.mechanic)).snapshot();
    expect(bare).not.toHaveProperty("audiences");
  });
});

describe("ownership: authority comes from live, held memberships", () => {
  const tree = definePermissions({
    doc: resource({
      actions: ["read", "delete"],
      relations: { org: { field: "org_id", memberOf: "org" } },
    }),
    member: resource({ collection: { assignRole: { manageRoles: true } } }),
  });
  const scoped = definePolicy(tree, {
    scopes: { org: { key: "org_id" }, team: { key: "team_id", within: "org" } },
    subject: (user: Principal | null) => user,
    roles: [
      role("admin", [allow([tree.doc.read, tree.doc.delete])], {
        on: "org",
        assignable: true,
      }),
      role("member", [allow(tree.doc.read)], { on: "org", assignable: true }),
      role("manager", [allow(tree.member.assignRole)], { on: "org" }),
      role("lead", [], { on: "team", assignable: true, assigns: ["crew"] }),
      role("crew", [], { on: "team", assignable: true }),
    ],
  });

  it("gives an expired membership no assign authority", async () => {
    const permdock = getPermDockSync(scoped, {
      id: "u_alice",
      tenant: "T",
      memberships: [
        { scope: "org", id: "T", roles: ["member"] },
        {
          scope: "org",
          id: "T",
          roles: ["admin"],
          via: "elevated",
          expiresAt: 1,
        },
      ],
    });
    expect(permdock.can(tree.doc.delete, { id: "d", org_id: "T" })).toBe(false);
    expect(permdock.assignableRoles().map((leaf) => leaf.key)).not.toContain(
      "admin",
    );
    expect(
      decideRoleChange(permdock, {
        kind: "assign",
        role: "admin",
        scope: "org",
        id: "T",
        target: { id: "u_bob", roles: ["member"] },
      }).outcome,
    ).toBe("denied");
  });

  it("lists no tenant reached only through an expired membership", async () => {
    const permdock = getPermDockSync(scoped, {
      id: "u_alice",
      memberships: [{ scope: "org", id: "T", roles: ["admin"], expiresAt: 1 }],
    });
    expect(permdock.tenants()).toStrictEqual([]);
    const pinned = getPermDockSync(
      scoped,
      {
        id: "u_alice",
        memberships: [
          { scope: "org", id: "T", roles: ["admin"], expiresAt: 1 },
        ],
      },
      { tenant: "T" },
    );
    expect(pinned.subject.principal?.tenant).toBeUndefined();
  });

  it("denies a nested change with no within to a manageRoles holder", async () => {
    const permdock = getPermDockSync(scoped, {
      id: "u_a",
      tenant: "T",
      memberships: [{ scope: "org", id: "T", roles: ["manager"] }],
    });
    expect(
      reasons(
        decideRoleChange(permdock, {
          kind: "assign",
          role: "lead",
          scope: "team",
          id: "X_of_B",
          target: { id: "u_x", roles: [] },
        }),
      ),
    ).toStrictEqual(["no-membership"]);
  });

  it("takes the tenant from the membership the actor holds on the instance", async () => {
    const permdock = getPermDockSync(scoped, {
      id: "u_lead",
      tenant: "A",
      memberships: [
        { scope: "team", id: "X", within: { org: "A" }, roles: ["lead"] },
      ],
    });
    const change: RoleChange = {
      kind: "assign",
      role: "crew",
      scope: "team",
      id: "X",
      target: { id: "u_c", roles: [] },
    };
    expect(decideRoleChange(permdock, change)).toMatchObject({
      outcome: "granted",
      role: "lead",
    });
    expect(
      decideRoleChange(permdock, { ...change, within: { org: "A" } }).outcome,
    ).toBe("granted");
    expect(
      reasons(decideRoleChange(permdock, { ...change, within: { org: "B" } })),
    ).toStrictEqual(["no-membership"]);
  });
});
