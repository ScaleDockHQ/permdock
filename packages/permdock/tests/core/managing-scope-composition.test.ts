import { describe, expect, it } from "vitest";

import type { Decision } from "../../src/core/decision.ts";
import type { MembershipSource } from "../../src/core/interfaces.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { Permission } from "../../src/core/permission-types.ts";
import type { Actor, Principal, Subject } from "../../src/core/subject.ts";

import { accessOutcome } from "../../src/core/access-outcome.ts";
import { accessSummary } from "../../src/core/access-summary.ts";
import { buildInstance } from "../../src/core/build-instance.ts";
import { expandedViewOf } from "../../src/core/expanded-view.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { actor, authenticated } from "../../src/core/grantee.ts";
import { instanceCache } from "../../src/core/instance-cache.ts";
import { decideInvitation } from "../../src/core/invitation.ts";
import { filterIds, permittedIds } from "../../src/core/may-use.ts";
import { claimsFirst } from "../../src/core/memberships.ts";
import { memoryMembershipSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { listPermissions } from "../../src/core/permission-registry.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { memoryPrincipalSource } from "../../src/core/principal-source.ts";
import { role } from "../../src/core/role-builder.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";

const permissions = definePermissions({
  invoice: resource({
    actions: { read: { readOnly: true }, update: {} },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  billing: resource({
    actions: { manage: {} },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  profile: resource({
    self: true,
    actions: { read: { readOnly: true }, update: {} },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  platform: resource({ actions: { audit: { readOnly: true } } }),
  partner: {
    tenant: resource({
      actions: { read: { readOnly: true } },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
  },
});

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organization_id" },
    partner: {
      key: "partner_id",
      manages: "organization",
      support: {
        kind: "reseller_support",
        forbid: [permissions.billing.manage],
      },
    },
  },
  roles: [
    role(
      "org_admin",
      [
        allow(permissions.invoice.read),
        allow(permissions.invoice.update),
        allow(permissions.billing.manage),
        allow(permissions.profile.read),
        allow(permissions.profile.update),
      ],
      { on: "organization", assigns: ["org_member"] },
    ),
    role("org_member", [allow(permissions.invoice.read)], {
      on: "organization",
    }),
    role("partner_owner", [allow(permissions.partner.tenant.read)], {
      on: "partner",
      assigns: ["partner_support"],
    }),
    role("partner_support", [allow(permissions.partner.tenant.read)], {
      on: "partner",
    }),
    role("platform_admin", [allow(permissions.platform.audit)]),
  ],
  delegations: [
    {
      from: authenticated(),
      to: actor("support"),
      permissions: [
        permissions.invoice,
        permissions.billing,
        permissions.profile,
        permissions.platform,
      ],
    },
  ],
  subject: (p: Principal) => p,
});

/** A check with no row: the type-level answer for any permission leaf. */
function rowless(
  view: { readonly can: PermDock["can"] },
  permission: Permission,
): boolean {
  // SAFETY: a rowless check of an instance permission is the check under test.
  return view.can(permission as never);
}

const uma: Principal = {
  id: "uma",
  roles: ["platform_admin"],
  memberships: [
    { scope: "organization", id: "T1", roles: ["org_admin"] },
    { scope: "organization", id: "T3", roles: ["org_admin"] },
  ],
};

const pat: Principal = {
  id: "pat",
  memberships: [
    { scope: "partner", id: "P1", roles: ["partner_owner"] },
    { scope: "organization", id: "T3", roles: ["org_member"] },
  ],
};

const reseller: Actor = {
  id: "sam",
  kind: "support",
  readOnly: false,
  sessionKind: "reseller_support",
  tenant: "T1",
  grantRef: "partners/P1",
};

function session(principal: Principal): Subject {
  return { principal, actor: reseller, context: {} };
}

const invT1 = { id: "inv-1", organization_id: "T1" };
const invT3 = { id: "inv-3", organization_id: "T3" };

function reasons(decision: Decision): readonly string[] {
  return decision.outcome === "denied"
    ? decision.denials.map((denial) => denial.reason)
    : [decision.outcome];
}

function clientOf(permdock: PermDock, tenant?: string): PermDock {
  return fromSnapshot(
    parseSnapshot(JSON.stringify(permdock.snapshot())),
    tenant === undefined ? {} : { tenant },
  );
}

describe("support session bound to a suspended or disabled tenant", () => {
  const lists = ["suspendedIn", "disabledIn"] as const;

  it.each(lists)("denies suspended when %s lists the bound tenant", (list) => {
    const principal: Principal = {
      id: "uma",
      memberships: [{ scope: "organization", id: "T3", roles: ["org_admin"] }],
      [list]: ["T1"],
    };
    for (const options of [{}, { tenant: "T1" }]) {
      const permdock = getPermDockSync(policy, session(principal), options);
      const decision = permdock.decide(permissions.invoice.read, invT1);
      expect(reasons(decision)).toContain("suspended");
      expect(accessOutcome(decision)).toBe("suspended");
      expect(permdock.can(permissions.invoice.read, invT1)).toBe(false);
      expect(permdock.can(permissions.invoice.read, invT3)).toBe(false);
      const client = clientOf(permdock);
      expect(client.can(permissions.invoice.read, invT1)).toBe(false);
      expect(client.can(permissions.invoice.read, invT3)).toBe(false);
      expect(
        reasons(
          clientOf(permdock, "T1").decide(permissions.invoice.read, invT1),
        ),
      ).toContain("suspended");
    }
  });

  it("answers suspended from a tenant() view of the bound tenant", () => {
    const principal: Principal = {
      id: "uma",
      memberships: [{ scope: "organization", id: "T3", roles: ["org_admin"] }],
      suspendedIn: ["T1"],
    };
    const root = getPermDockSync(policy, session(principal));
    expect(
      reasons(root.tenant("T1").decide(permissions.invoice.read, invT1)),
    ).toContain("suspended");
    const elsewhere = root.tenant("T3").decide(permissions.invoice.read, invT3);
    expect(elsewhere.outcome).toBe("denied");
    expect(reasons(elsewhere)).not.toContain("suspended");
  });

  it("does not answer suspended for a bound tenant that is neither held nor suspended", () => {
    const principal: Principal = {
      id: "uma",
      memberships: [{ scope: "organization", id: "T3", roles: ["org_admin"] }],
    };
    const permdock = getPermDockSync(policy, session(principal));
    const decision = permdock.decide(permissions.invoice.read, invT1);
    expect(decision.outcome).toBe("denied");
    expect(reasons(decision)).not.toContain("suspended");
    expect(accessOutcome(decision)).not.toBe("suspended");
    expect(permdock.can(permissions.invoice.read, invT3)).toBe(false);
  });
});

describe("support session and the per-root memo", () => {
  it("grants nothing outside the bound tenant through tenant() views", () => {
    const root = getPermDockSync(policy, session(uma));
    const before = root.tenant("T3");
    expect(root.can(permissions.invoice.read, invT1)).toBe(true);
    const after = root.tenant("T3");
    for (const view of [before, after, root.tenant("T1"), root]) {
      expect(view.can(permissions.invoice.read, invT3)).toBe(false);
      expect(view.can(permissions.invoice.update, invT3)).toBe(false);
      expect(rowless(view, permissions.platform.audit)).toBe(false);
      expect(view.can(permissions.billing.manage, invT1)).toBe(false);
    }
    expect(root.tenant("T1").can(permissions.invoice.read, invT1)).toBe(true);
    // A view of another tenant holds nothing, as its snapshot client does.
    expect(before.can(permissions.invoice.read, invT1)).toBe(false);
    expect(
      clientOf(root).tenant("T3").can(permissions.invoice.read, invT1),
    ).toBe(false);
  });

  it("keeps the whole user and the session apart when both come from one principal", () => {
    const whole = getPermDockSync(policy, uma, { tenant: "T3" });
    const bound = getPermDockSync(policy, session(uma), { tenant: "T3" });
    expect(whole.can(permissions.invoice.read, invT3)).toBe(true);
    expect(bound.can(permissions.invoice.read, invT3)).toBe(false);
    expect(whole.tenant("T1").can(permissions.billing.manage, invT1)).toBe(
      true,
    );
    expect(bound.tenant("T1").can(permissions.billing.manage, invT1)).toBe(
      false,
    );
  });

  it("holds through a snapshot-backed instance and its tenant views", () => {
    const root = getPermDockSync(policy, session(uma));
    for (const client of [
      clientOf(root),
      clientOf(root, "T3"),
      clientOf(root).tenant("T3"),
      clientOf(root.tenant("T3")),
    ]) {
      expect(client.can(permissions.invoice.read, invT3)).toBe(false);
      expect(rowless(client, permissions.platform.audit)).toBe(false);
      expect(client.can(permissions.billing.manage, invT1)).toBe(false);
    }
    expect(clientOf(root).can(permissions.invoice.read, invT1)).toBe(true);
  });

  it("lists no id outside the bound tenant", () => {
    const root = getPermDockSync(policy, session(uma));
    for (const view of [root, root.tenant("T3")]) {
      expect(
        permittedIds(view, permissions.invoice.read, "organization"),
      ).toStrictEqual(["T1"]);
      expect(
        permittedIds(view, permissions.billing.manage, "organization").filter(
          (id) => id !== "T1",
        ),
      ).toStrictEqual([]);
    }
    expect(
      permittedIds(root, permissions.partner.tenant.read, "partner"),
    ).toStrictEqual([]);
    expect(filterIds(root, permissions.invoice.read, ["T1", "T3"])).toSatisfy(
      (ids: readonly string[]) => !ids.includes("T3"),
    );
  });

  it("keeps the forbidden set out of the grants of another permission", () => {
    const root = getPermDockSync(policy, session(uma));
    const keyed = (key: string): readonly string[] => [
      ...new Set(
        (expandedViewOf(root)?.(key).grants ?? []).map(
          (grant) => grant.permission,
        ),
      ),
    ];
    expect(keyed("invoice.read")).toStrictEqual(["invoice.read"]);
    expect(keyed("billing.manage")).toStrictEqual(["billing.manage"]);
    expect(
      expandedViewOf(root)?.("billing.manage").grants.map(
        (grant) => grant.effect,
      ),
    ).toContain("deny");
    const snapshot = parseSnapshot(JSON.stringify(root.snapshot()));
    const client = fromSnapshot(snapshot);
    expect(client.can(permissions.billing.manage, invT1)).toBe(false);
    expect(root.where(permissions.billing.manage).condition).toStrictEqual({
      op: "or",
      conditions: [],
    });
    expect(root.where(permissions.invoice.read).condition).not.toStrictEqual({
      op: "or",
      conditions: [],
    });
  });

  it("answers a self resource for the bound tenant's user only without the forbidden set", () => {
    const root = getPermDockSync(policy, session(uma));
    expect(rowless(root, permissions.profile.read)).toBe(true);
    const other = getPermDockSync(policy, session(uma), { tenant: "T3" });
    expect(rowless(other, permissions.profile.read)).toBe(false);
  });
});

describe("granted permissions under managing scopes and support sessions", () => {
  const keys = (list: readonly { readonly key: string }[]): string[] =>
    list.map((permission) => permission.key).toSorted();

  /** What a check with no row grants in `tenant`, by key. */
  const typeLevel = (permdock: PermDock, tenant: string): string[] =>
    listPermissions(permissions)
      .filter((permission) => rowless(permdock.tenant(tenant), permission))
      .map((permission) => permission.key)
      .toSorted();

  /** Every tenant's set is what `grantedPermissions` and `can` answer there. */
  const expectParity = (
    permdock: PermDock,
    tenants?: readonly string[],
  ): void => {
    const sets = permdock.grantedPermissionSets(
      tenants === undefined ? {} : { tenants },
    );
    expect(Object.keys(sets.tenants).toSorted()).toStrictEqual(
      [...(tenants ?? permdock.tenants())].toSorted(),
    );
    for (const [tenant, index] of Object.entries(sets.tenants)) {
      const listed = keys(sets.sets[index] ?? []);
      expect(listed).toStrictEqual(
        keys(permdock.grantedPermissions({ tenant })),
      );
      expect(listed).toStrictEqual(typeLevel(permdock, tenant));
    }
  };

  it("gives a managing-scope member the same per-tenant sets as grantedPermissions", () => {
    const permdock = getPermDockSync(policy, pat);
    expect(permdock.tenants()).toStrictEqual(["T3"]);
    expectParity(permdock);
    expectParity(permdock, ["T1", "T3"]);
    expect(keys(permdock.grantedPermissions({ tenant: "T3" }))).toContain(
      "invoice.read",
    );
    expect(keys(permdock.grantedPermissions({ tenant: "T1" }))).not.toContain(
      "invoice.read",
    );
  });

  it("narrows grantedPermissions and grantedPermissionSets to the bound tenant", () => {
    const permdock = getPermDockSync(policy, session(uma));
    expect(permdock.tenants()).toStrictEqual(["T1"]);
    expectParity(permdock);
    expectParity(permdock, ["T1", "T3"]);
    const inT1 = keys(permdock.grantedPermissions({ tenant: "T1" }));
    expect(inT1).toContain("invoice.update");
    expect(inT1).not.toContain("billing.manage");
    expect(inT1).not.toContain("platform.audit");
    expect(keys(permdock.grantedPermissions({ tenant: "T3" }))).toStrictEqual(
      [],
    );
  });

  it("summarises a managing-scope member without the tenants it manages", async () => {
    const caller = getPermDockSync(
      policy,
      { ...uma, tenant: "T3" },
      {
        principals: memoryPrincipalSource({ principals: [pat, uma] }),
        memberships: memoryMembershipSource({
          pat: pat.memberships ?? [],
          uma: uma.memberships ?? [],
        }),
      },
    );
    const inT3 = await accessSummary(caller, "pat");
    expect(inT3?.memberships).toStrictEqual([
      { scope: "organization", id: "T3", roles: ["org_member"] },
    ]);
    expect(keys(inT3?.permissions ?? [])).toStrictEqual(
      keys(getPermDockSync(policy, pat, { tenant: "T3" }).grantedPermissions()),
    );
    const inT1 = await accessSummary(caller.tenant("T1"), "pat");
    expect(inT1?.memberships ?? []).toStrictEqual([]);
  });
});

describe("invitations into a managing scope", () => {
  it("lets a holder of the assigning role invite into its own instance only", async () => {
    const permdock = getPermDockSync(policy, pat);
    const own = await decideInvitation(permdock, {
      scope: "partner",
      id: "P1",
      roles: ["partner_support"],
      invitee: { email: "new@example.com" },
    });
    expect(own.outcome).toBe("granted");
    const other = await decideInvitation(permdock, {
      scope: "partner",
      id: "P2",
      roles: ["partner_support"],
      invitee: { email: "new@example.com" },
    });
    expect(other.outcome).toBe("denied");
  });

  it("denies an invitation from a tenant-bound support session into the managing scope", async () => {
    const principal: Principal = {
      ...pat,
      memberships: [
        ...(pat.memberships ?? []),
        { scope: "organization", id: "T1", roles: ["org_admin"] },
      ],
    };
    const permdock = getPermDockSync(policy, session(principal));
    const decision = await decideInvitation(permdock, {
      scope: "partner",
      id: "P1",
      roles: ["partner_support"],
      invitee: { email: "new@example.com" },
    });
    expect(decision.outcome).toBe("denied");
  });
});

describe("support sessions and the instance cache", () => {
  it("never answers a support session with the instance cached for the plain user", async () => {
    const source: MembershipSource = {
      membershipsFor: () => [...(uma.memberships ?? [])],
      version: () => 1,
    };
    const instances = instanceCache();
    const sources = { memberships: claimsFirst(source), instances };
    const versioned: Principal = { ...uma, authzVersion: 1 };
    const user: Subject = { principal: versioned, context: {} };
    const plain = await buildInstance({ policy, user, sources });
    const bound = await buildInstance({
      policy,
      user: session(versioned),
      sources,
    });
    const again = await buildInstance({
      policy,
      user: session(versioned),
      sources,
    });
    const elsewhere = await buildInstance({
      policy,
      user: { ...session(versioned), actor: { ...reseller, tenant: "T3" } },
      sources,
    });
    expect(bound.permdock).not.toBe(plain.permdock);
    expect(again.permdock).toBe(bound.permdock);
    expect(elsewhere.permdock).not.toBe(bound.permdock);
    const inT3 = (permdock: PermDock): boolean =>
      permdock.tenant("T3").can(permissions.invoice.read, invT3);
    expect(inT3(plain.permdock)).toBe(true);
    expect(inT3(bound.permdock)).toBe(false);
    expect(inT3(elsewhere.permdock)).toBe(true);
    expect(bound.permdock.can(permissions.invoice.read, invT1)).toBe(true);
    expect(elsewhere.permdock.can(permissions.invoice.read, invT1)).toBe(false);
  });
});
