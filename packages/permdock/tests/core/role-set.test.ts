import { describe, expect, it } from "vitest";

import type { RoleReplacement, RoleSet } from "../../src/core/role-set.ts";
import type { Principal } from "../../src/core/subject.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { decideRoleReplacement, decideRoleSet } from "../../src/index.ts";
import { customRoles, personas, policy } from "../fixtures/named-scopes.ts";

function permdockFor(principal: Principal | null) {
  return getPermDockSync(policy, principal, {
    customRoles: memoryCustomRoleSource(customRoles),
    tenant: "T",
  });
}

function reasons(decision: ReturnType<typeof decideRoleSet>) {
  return decision.outcome === "denied"
    ? decision.denials.map((denial) => denial.reason)
    : [];
}

const member = { id: "u_bob", via: "staff", roles: ["member"] };

type ReplacementFields = Partial<
  Pick<RoleReplacement, "from" | "to" | "target" | "holders">
>;

const inT = (extra: ReplacementFields): RoleReplacement => ({
  from: "member",
  to: "admin",
  scope: "organization",
  id: "T",
  target: member,
  ...extra,
});

describe(decideRoleReplacement, () => {
  it("grants an owner promoting a member to admin", () => {
    const owner = permdockFor(personas.owner);
    expect(decideRoleReplacement(owner, inT({}))).toMatchObject({
      outcome: "granted",
      assign: ["admin"],
      revoke: ["member"],
      changes: [
        { outcome: "granted", change: { kind: "revoke", role: "member" } },
        { outcome: "granted", change: { kind: "assign", role: "admin" } },
      ],
    });
  });

  it("takes Role leaves as well as names", () => {
    const owner = permdockFor(personas.owner);
    const { member: from, admin: to } = policy.vocabulary.roles;
    expect(decideRoleReplacement(owner, inT({ from, to })).outcome).toBe(
      "granted",
    );
  });

  it("denies an admin handing out admin and keeps the last owner", () => {
    const admin = permdockFor(personas.admin);
    const owner = permdockFor(personas.owner);
    expect(reasons(decideRoleReplacement(admin, inT({})))).toStrictEqual([
      "not-assignable-by",
    ]);
    const lastOwner = inT({
      from: "owner",
      target: { id: "u_other", via: "staff", roles: ["owner"] },
    });
    expect(
      reasons(
        decideRoleReplacement(owner, { ...lastOwner, holders: { owner: 1 } }),
      ),
    ).toStrictEqual(["last-holder"]);
    expect(reasons(decideRoleReplacement(owner, lastOwner))).toStrictEqual([
      "last-holder",
    ]);
    expect(
      decideRoleReplacement(owner, { ...lastOwner, holders: { owner: 2 } })
        .outcome,
    ).toBe("granted");
  });

  it("refuses demoting yourself", () => {
    const owner = permdockFor(personas.owner);
    expect(
      reasons(
        decideRoleReplacement(
          owner,
          inT({
            from: "owner",
            target: { id: "u_owner", via: "staff", roles: ["owner"] },
            holders: { owner: 2 },
          }),
        ),
      ),
    ).toStrictEqual(["self-demotion", "not-assignable-by"]);
  });

  it.each([
    { name: "the same role twice", extra: { to: "member" } },
    { name: "a role the target does not hold", extra: { from: "viewer" } },
    { name: "an empty role name", extra: { to: "" } },
    {
      name: "a target without roles",
      extra: { target: { id: "u_bob", via: "staff" } },
    },
  ])("denies $name with validation", ({ extra }) => {
    const owner = permdockFor(personas.owner);
    const decision = decideRoleReplacement(
      owner,
      // SAFETY: malformed on purpose, the boundary input a caller may send
      inT(extra as ReplacementFields),
    );
    expect(decision).toMatchObject({
      outcome: "denied",
      assign: [],
      revoke: [],
      changes: [],
    });
    expect(reasons(decision)).toStrictEqual(["validation"]);
  });

  it("denies an undeclared role", () => {
    const owner = permdockFor(personas.owner);
    expect(
      reasons(decideRoleReplacement(owner, inT({ to: "ghost" }))),
    ).toStrictEqual(["unknown-role"]);
  });
});

describe(decideRoleSet, () => {
  const set = (extra: Partial<RoleSet>): RoleSet =>
    // SAFETY: the base is a named-scope set; tests override one field at a time
    ({
      roles: ["admin", "viewer"],
      scope: "organization",
      id: "T",
      target: member,
      ...extra,
    }) as RoleSet;

  it("diffs the target's roles into revokes and assigns", () => {
    const owner = permdockFor(personas.owner);
    const decision = decideRoleSet(owner, set({}));
    expect(decision).toMatchObject({
      outcome: "granted",
      assign: ["admin", "viewer"],
      revoke: ["member"],
    });
    expect(decision.changes.map((change) => change.change.kind)).toStrictEqual([
      "revoke",
      "assign",
      "assign",
    ]);
  });

  it("is granted with nothing to change when the set equals the roles held", () => {
    const owner = permdockFor(personas.owner);
    expect(
      decideRoleSet(owner, set({ roles: ["member", "member"] })),
    ).toStrictEqual({
      outcome: "granted",
      assign: [],
      revoke: [],
      changes: [],
    });
  });

  it("denies the whole set when one change is denied", () => {
    const admin = permdockFor(personas.admin);
    const decision = decideRoleSet(admin, set({}));
    expect(decision).toMatchObject({
      outcome: "denied",
      assign: ["admin", "viewer"],
      revoke: ["member"],
      denials: [{ role: "admin", reason: "not-assignable-by" }],
    });
    expect(decision.changes.map((change) => change.outcome)).toStrictEqual([
      "granted",
      "denied",
      "granted",
    ]);
  });

  it("assigns a custom role of the tenant", () => {
    const owner = permdockFor(personas.owner);
    expect(decideRoleSet(owner, set({ roles: ["mechanic"] }))).toMatchObject({
      outcome: "granted",
      assign: ["mechanic"],
      revoke: ["member"],
    });
  });

  it.each([
    { name: "roles that are not a list", extra: { roles: "admin" } },
    { name: "a malformed role", extra: { roles: [42] } },
    { name: "a target without roles", extra: { target: { id: "u_bob" } } },
    {
      name: "target roles that are not names",
      extra: { target: { id: "u_bob", roles: [null] } },
    },
  ])("denies $name with validation", ({ extra }) => {
    const owner = permdockFor(personas.owner);
    // SAFETY: malformed on purpose, the boundary input a caller may send
    const malformed = extra as unknown as Partial<RoleSet>;
    expect(reasons(decideRoleSet(owner, set(malformed)))).toStrictEqual([
      "validation",
    ]);
  });

  it("denies an anonymous subject and a snapshot-backed instance", () => {
    expect(reasons(decideRoleSet(permdockFor(null), set({})))).toStrictEqual([
      "anonymous",
    ]);
    const snapshot = permdockFor(personas.owner).snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("expected an unsigned snapshot");
    }
    expect(
      reasons(decideRoleSet(fromSnapshot(snapshot), set({}))),
    ).toStrictEqual(["unsupported"]);
    expect(
      reasons(decideRoleReplacement(fromSnapshot(snapshot), inT({}))),
    ).toStrictEqual(["unsupported"]);
  });
});

describe("role sets and exclusiveWith", () => {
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
      role("primary", [allow([tree.payment.create, tree.payment.approve])], {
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
  const permdock = getPermDockSync(strict, {
    id: "u_primary",
    tenant: "o1",
    memberships: [{ scope: "org", id: "o1", roles: ["primary"] }],
  });
  const target = { id: "u_next", roles: ["creator"] };

  it("lets a replacement swap one exclusive role for the other", () => {
    expect(
      decideRoleReplacement(permdock, {
        from: "creator",
        to: "approver",
        scope: "org",
        id: "o1",
        target,
      }).outcome,
    ).toBe("granted");
  });

  it("denies a set that would hold both", () => {
    expect(
      reasons(
        decideRoleSet(permdock, {
          roles: ["creator", "approver"],
          scope: "org",
          id: "o1",
          target,
        }),
      ),
    ).toStrictEqual(["conflicting-role"]);
  });
});
