import { describe, expect, it } from "vitest";

import type { AdvisorInvitation } from "../../src/core/advisor-access.ts";
import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { RoleBinding } from "../../src/core/policy-types.ts";
import type { Membership, Principal } from "../../src/core/subject.ts";

import {
  advisorAccess,
  advisorTenants,
  decideAdvisorInvitation,
  decideAdvisorJoin,
} from "../../src/core/advisor-access.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { authenticated } from "../../src/core/grantee.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { decideRoleChange } from "../../src/index.ts";

const Row = {
  "~standard": {
    version: 1,
    vendor: "test",
    validate: (value: unknown) => ({ value }),
  },
} as const;

const org = { org: { field: "org_id", memberOf: "organization" } } as const;

const permissions = definePermissions({
  invoice: resource(Row, {
    id: "id",
    actions: ["read", "update"],
    relations: org,
  }),
  bill: resource(Row, { id: "id", actions: ["approve"], relations: org }),
  employee: resource(Row, { id: "id", actions: ["read"], relations: org }),
});

const scopes = {
  organization: { key: "org_id" },
  partner: { key: "partner_id", manages: "organization" },
} as const;

const DAY = 86_400;

const accountant = advisorAccess({
  role: "accountant",
  on: "organization",
  kind: "accountant",
  from: "organization",
  maxDuration: 365 * DAY,
  grants: [
    allow(permissions.invoice.read),
    allow(permissions.bill.approve, { fields: ["status", "note"] }),
  ],
  fields: { invoice: ["number", "total"], bill: ["status"] },
  forbid: [permissions.employee],
});

const policy = definePolicy(permissions, {
  scopes,
  roles: [
    role(
      "owner",
      [allow([permissions.invoice.read, permissions.employee.read])],
      { on: "organization", for: ["staff"], assigns: ["accountant"] },
    ),
    role("staff", [allow(permissions.employee.read)], { on: "organization" }),
    accountant,
  ],
  grants: [],
  subject: (user: Principal | null) => user,
});

const now = (): number => Math.floor(Date.now() / 1000);

function advisorMembership(extra: Partial<Membership> = {}): Membership {
  return {
    scope: "organization",
    id: "B",
    roles: ["accountant", "staff", "owner"],
    via: "accountant",
    expiresAt: now() + DAY,
    member: { group: "A" },
    ...extra,
  };
}

function permdockFor(
  memberships: readonly Membership[],
  options: Parameters<typeof getPermDockSync>[2] = {},
): PermDock {
  return getPermDockSync(
    policy,
    { id: "u_acc", memberships, tenant: "B" },
    options,
  );
}

const firmMembership: Membership = {
  scope: "organization",
  id: "A",
  roles: ["staff"],
  via: "staff",
};

const invoice = { id: "i1", org_id: "B", number: "7", total: 10, cost: 4 };

describe("an advisor membership", () => {
  it("holds the advisor role of its kind and nothing else", () => {
    const permdock = permdockFor([advisorMembership()]);
    expect(permdock.can(permissions.invoice.read, invoice)).toBe(true);
    expect(
      permdock.can(permissions.employee.read, { id: "e1", org_id: "B" }),
    ).toBe(false);
  });

  it("holds nothing without expiresAt, or once expired", () => {
    const { expiresAt: _dropped, ...open } = advisorMembership();
    expect(permdockFor([open]).can(permissions.invoice.read, invoice)).toBe(
      false,
    );
    expect(
      permdockFor([advisorMembership({ expiresAt: now() - 1 })]).can(
        permissions.invoice.read,
        invoice,
      ),
    ).toBe(false);
  });

  it("reaches no other tenant", () => {
    expect(
      permdockFor([advisorMembership()]).can(permissions.invoice.read, {
        ...invoice,
        org_id: "C",
      }),
    ).toBe(false);
  });

  it("leaves a staff membership of the same person alone", () => {
    const permdock = permdockFor([firmMembership]);
    expect(
      permdock
        .tenant("A")
        .can(permissions.employee.read, { id: "e1", org_id: "A" }),
    ).toBe(true);
  });

  it("never reaches a forbidden permission, even through a grant to everyone", () => {
    const open = definePolicy(permissions, {
      scopes,
      roles: [accountant],
      grants: [allow(permissions.employee.read, { to: authenticated() })],
      subject: (user: Principal | null) => user,
    });
    const row = { id: "e1", org_id: "B" };
    const as = (memberships: readonly Membership[]) =>
      getPermDockSync(open, { id: "u_acc", tenant: "B", memberships });
    expect(as([]).can(permissions.employee.read, row)).toBe(true);
    expect(
      as([advisorMembership()]).decide(permissions.employee.read, row),
    ).toMatchObject({ outcome: "denied", denials: [{ reason: "deny" }] });
  });
});

describe("the field ceiling", () => {
  it("clips an allow without fields to the ceiling", () => {
    const permdock = permdockFor([advisorMembership()]);
    expect(permdock.pick(permissions.invoice.read, invoice)).toStrictEqual({
      number: "7",
      total: 10,
    });
    expect(
      permdock.can(permissions.invoice.read, invoice, { field: "cost" }),
    ).toBe(false);
  });

  it("intersects an allow that lists fields with the ceiling", () => {
    const grant = policy.rolesByName
      .get("accountant")
      ?.grants.find((item) => item.permission.key === "bill.approve");
    expect(grant?.fields).toStrictEqual(["status"]);
  });

  it("clips a grant a second role() of the same name adds", () => {
    const merged = definePolicy(permissions, {
      scopes,
      roles: [
        accountant,
        role("accountant", [allow(permissions.invoice.update)], {
          on: "organization",
        }),
      ],
      subject: (user: Principal | null) => user,
    });
    const update = merged.rolesByName
      .get("accountant")
      ?.grants.find((item) => item.permission.key === "invoice.update");
    expect(update?.fields).toStrictEqual(["number", "total"]);
  });
});

describe("declaring advisor access", () => {
  const define =
    (
      roles: readonly RoleBinding<Extract<keyof typeof scopes, string>>[],
      grants: Parameters<typeof definePolicy>[1]["grants"] = [],
    ) =>
    () =>
      definePolicy(permissions, {
        scopes,
        roles,
        grants,
        subject: (user: Principal | null) => user,
      });

  it("accepts a managing scope as the firm", () => {
    expect(
      define([
        advisorAccess({
          role: "auditor",
          on: "organization",
          from: "partner",
          maxDuration: DAY,
          grants: [allow(permissions.invoice.read)],
        }),
      ]),
    ).not.toThrow();
  });

  it("refuses a firm scope that is neither the root nor a managing scope", () => {
    expect(
      define([
        advisorAccess({
          role: "auditor",
          on: "organization",
          from: "nowhere",
          maxDuration: DAY,
          grants: [],
        }),
      ]),
    ).toThrow(/neither the root scope nor a managing scope/u);
  });

  it("refuses a ceiling on an undeclared resource", () => {
    expect(
      define([
        advisorAccess({
          role: "auditor",
          on: "organization",
          from: "organization",
          maxDuration: DAY,
          grants: [],
          fields: { payslip: ["net"] },
        }),
      ]),
    ).toThrow(/payslip/u);
  });

  it("refuses another role that lists the advisor kind", () => {
    expect(
      define([
        accountant,
        role("helper", [allow(permissions.employee.read)], {
          on: "organization",
          for: ["accountant"],
        }),
      ]),
    ).toThrow(/only advisorAccess roles/u);
  });

  it("refuses a grant outside the role that names the advisor role", () => {
    expect(
      define(
        [accountant],
        [
          allow(permissions.employee.read, {
            to: { kind: "role", role: "accountant", scope: "organization" },
          }),
        ],
      ),
    ).toThrow(/declare it in advisorAccess grants/u);
  });

  it("refuses a duration that is not a positive number of seconds", () => {
    expect(() =>
      advisorAccess({
        role: "auditor",
        from: "organization",
        maxDuration: 0,
        grants: [],
      }),
    ).toThrow(/whole number of seconds above 0/u);
  });
});

describe("role changes on an advisor membership", () => {
  it("denies assigning a role that is not an advisor role of the kind", () => {
    const owner = getPermDockSync(policy, {
      id: "u_owner",
      tenant: "B",
      memberships: [
        { scope: "organization", id: "B", roles: ["owner"], via: "staff" },
      ],
    });
    const decision = decideRoleChange(owner, {
      kind: "assign",
      role: "staff",
      scope: "organization",
      id: "B",
      target: { id: "u_acc", via: "accountant", roles: ["accountant"] },
    });
    expect(decision.outcome).toBe("denied");
    expect(
      decision.outcome === "denied"
        ? decision.denials.map((denial) => denial.reason)
        : [],
    ).toContain("not-allowed-for-membership");
  });
});

describe("the invite and join flow", () => {
  const owner = getPermDockSync(policy, {
    id: "u_owner",
    tenant: "B",
    memberships: [
      { scope: "organization", id: "B", roles: ["owner"], via: "staff" },
    ],
  });

  const invite = (extra: Record<string, unknown> = {}) =>
    decideAdvisorInvitation(owner, {
      id: "B",
      firm: "A",
      invitee: { id: "u_acc" },
      roles: ["accountant"],
      expiresAt: now() + 30 * DAY,
      reason: "Year-end close",
      ...extra,
    });

  it("grants an invitation that names the firm and the expiry", async () => {
    const decision = await invite();
    expect(decision.outcome).toBe("granted");
    if (decision.outcome !== "granted") {
      return;
    }
    expect(decision.invitation).toMatchObject({
      scope: "organization",
      id: "B",
      roles: ["accountant"],
      invitee: { id: "u_acc", via: "accountant" },
      invitedBy: "u_owner",
      firm: { scope: "organization", id: "A" },
      reason: "Year-end close",
    });
  });

  it("denies an expiry beyond maxDuration or in the past", async () => {
    for (const expiresAt of [now() + 400 * DAY, now() - 10, undefined]) {
      const decision = await invite({ expiresAt });
      expect(decision.outcome).toBe("denied");
      expect(
        decision.outcome === "denied" ? decision.denials[0]?.reason : null,
      ).toBe("validation");
    }
  });

  it("denies a role that is not an advisor role", async () => {
    const decision = await invite({ roles: ["staff"] });
    expect(
      decision.outcome === "denied" ? decision.denials[0]?.reason : null,
    ).toBe("not-allowed-for-membership");
  });

  it("denies the client as its own firm", async () => {
    const decision = await invite({ firm: "B" });
    expect(decision.outcome).toBe("denied");
  });

  it("denies an inviter whose roles do not assign the advisor role", async () => {
    const staff = getPermDockSync(policy, {
      id: "u_staff",
      tenant: "B",
      memberships: [
        { scope: "organization", id: "B", roles: ["staff"], via: "staff" },
      ],
    });
    const decision = await decideAdvisorInvitation(staff, {
      id: "B",
      firm: "A",
      invitee: { id: "u_acc" },
      roles: ["accountant"],
      expiresAt: now() + DAY,
    });
    expect(
      decision.outcome === "denied"
        ? decision.denials.map((denial) => denial.reason)
        : [],
    ).toContain("not-assignable-by");
  });

  it("joins a member of the firm with the advisor membership to write", async () => {
    const invited = await invite();
    if (invited.outcome !== "granted") {
      throw new Error("expected an invitation");
    }
    const advisor = getPermDockSync(policy, {
      id: "u_acc",
      memberships: [firmMembership],
    });
    const joined = await decideAdvisorJoin(advisor, {
      invitation: invited.invitation,
    });
    expect(joined).toStrictEqual({
      outcome: "granted",
      membership: {
        scope: "organization",
        id: "B",
        roles: ["accountant"],
        via: "accountant",
        expiresAt: invited.invitation.expiresAt,
        grantedBy: "u_owner",
        member: { group: "A" },
        reason: "Year-end close",
      },
    });
  });

  it("denies a joiner outside the firm, and a lapsed invitation", async () => {
    const invited = await invite();
    if (invited.outcome !== "granted") {
      throw new Error("expected an invitation");
    }
    const outsider = getPermDockSync(policy, { id: "u_acc", memberships: [] });
    const left = await decideAdvisorJoin(outsider, {
      invitation: invited.invitation,
    });
    expect(left.outcome === "denied" ? left.denials[0]?.reason : null).toBe(
      "no-membership",
    );
    const advisor = getPermDockSync(policy, {
      id: "u_acc",
      memberships: [firmMembership],
    });
    const lapsed: AdvisorInvitation = {
      ...invited.invitation,
      expiresAt: now() - 1,
    };
    const late = await decideAdvisorJoin(advisor, { invitation: lapsed });
    expect(late.outcome === "denied" ? late.denials[0]?.reason : null).toBe(
      "expired-membership",
    );
  });
});

describe("the client overview", () => {
  it("lists the live client tenants with their firm", () => {
    const permdock = permdockFor([
      firmMembership,
      advisorMembership(),
      advisorMembership({ id: "C", expiresAt: now() - 1 }),
    ]);
    expect(advisorTenants(permdock)).toMatchObject([
      { tenant: "B", kind: "accountant", firm: "A", roles: ["accountant"] },
    ]);
  });
});

describe("decision events under an advisor membership", () => {
  it("mark a granted row decision as a logged read and name the firm", () => {
    const events: DecisionEvent[] = [];
    const permdock = permdockFor([advisorMembership()], {
      sink: {
        write: (batch) => {
          for (const event of batch) {
            if (event.type === "decision") {
              events.push(event);
            }
          }
        },
      },
    });
    permdock.can(permissions.invoice.read, invoice);
    expect(events[0]).toMatchObject({
      outcome: "granted",
      audit: "read",
      via: "accountant",
      membership: { member: { group: "A" } },
    });
  });
});
