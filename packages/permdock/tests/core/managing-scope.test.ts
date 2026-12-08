import { describe, expect, it } from "vitest";

import type { CustomRole, Principal, Subject } from "../../src/core/subject.ts";

import { decideCustomRole } from "../../src/core/decide-custom-role.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { actor, authenticated } from "../../src/core/grantee.ts";
import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { decideRoleChange } from "../../src/core/ownership.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import {
  activeFor,
  resolveScope,
  scopeList,
  tenantOf,
} from "../../src/core/scopes.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { policyMatrix } from "../../src/testing/policy-matrix.ts";

const permissions = definePermissions({
  organization: resource({
    actions: { read: {}, delete: {} },
    relations: {
      organization: { field: "id", memberOf: "organization" },
      partner: { field: "partner_id", memberOf: "partner" },
    },
  }),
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
  apiKey: resource({
    actions: { create: {} },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  dataExport: resource({
    actions: { create: {} },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  auditLog: resource({
    actions: { reveal: { readOnly: true } },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  platform: resource({ actions: { audit: { readOnly: true } } }),
  partner: {
    tenant: resource({
      actions: { read: { readOnly: true }, create: {} },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    member: resource({
      actions: { manage: {} },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    contract: resource({
      actions: { offer: {} },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    commission: resource({
      actions: { read: { readOnly: true } },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    audit: resource({
      actions: { read: { readOnly: true } },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    user: resource({
      actions: { impersonate: { interactiveOnly: true } },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
  },
});

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organization_id" },
    customer: { key: "customer_id", within: "organization" },
    partner: {
      key: "partner_id",
      manages: "organization",
      support: {
        kind: "reseller_support",
        forbid: [
          permissions.billing.manage,
          permissions.organization.delete,
          permissions.apiKey.create,
          permissions.dataExport.create,
          permissions.auditLog.reveal,
        ],
      },
    },
  },
  roles: [
    role(
      "org_admin",
      [
        allow(permissions.organization.read),
        allow(permissions.organization.delete),
        allow(permissions.invoice.read),
        allow(permissions.invoice.update),
        allow(permissions.billing.manage),
        allow(permissions.apiKey.create),
        allow(permissions.dataExport.create),
        allow(permissions.auditLog.reveal),
      ],
      { on: "organization" },
    ),
    role(
      "partner_owner",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.tenant.create),
        allow(permissions.partner.member.manage),
        allow(permissions.partner.contract.offer),
        allow(permissions.partner.commission.read),
        allow(permissions.partner.audit.read),
        allow(permissions.partner.user.impersonate),
      ],
      { on: "partner", min: 1, assigns: ["partner_admin", "partner_support"] },
    ),
    role(
      "partner_admin",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.tenant.create),
        allow(permissions.partner.member.manage),
        allow(permissions.partner.commission.read),
        allow(permissions.partner.audit.read),
      ],
      { on: "partner" },
    ),
    role(
      "partner_support",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.user.impersonate),
      ],
      { on: "partner" },
    ),
    role("platform_admin", [allow(permissions.platform.audit)], {
      assigns: ["partner_owner"],
    }),
  ],
  delegations: [
    {
      from: authenticated(),
      to: actor("support"),
      permissions: [
        permissions.organization,
        permissions.invoice,
        permissions.billing,
        permissions.apiKey,
        permissions.dataExport,
        permissions.auditLog,
        permissions.platform,
      ],
    },
  ],
  subject: (p: Principal) => p,
});

const pat: Principal = {
  id: "pat",
  memberships: [{ scope: "partner", id: "P1", roles: ["partner_owner"] }],
};

const sam: Principal = {
  id: "sam",
  memberships: [{ scope: "partner", id: "P1", roles: ["partner_support"] }],
};

const samDelegated: Subject = {
  principal: sam,
  actor: { id: "other", kind: "impersonation" },
  context: {},
};

const uma: Principal = {
  id: "uma",
  roles: ["platform_admin"],
  tenant: "T1",
  memberships: [
    { scope: "organization", id: "T1", roles: ["org_admin"] },
    { scope: "organization", id: "T3", roles: ["org_admin"] },
  ],
};

const umaInT3: Principal = { ...uma, tenant: "T3" };

const umaResellerSession: Subject = {
  principal: umaInT3,
  actor: {
    id: "sam",
    kind: "support",
    readOnly: false,
    sessionKind: "reseller_support",
    tenant: "T1",
    grantRef: "partners/P1",
  },
  context: {},
};

const umaPlatformSession: Subject = {
  principal: umaInT3,
  actor: {
    id: "root",
    kind: "support",
    readOnly: false,
    sessionKind: "support",
    tenant: "T1",
  },
  context: {},
};

const rootUser: Principal = { id: "root", roles: ["platform_admin"] };

describe("managing scope: declaration and validation", () => {
  it("rejects manages declared first", () => {
    expect(() =>
      definePolicy(permissions, {
        scopes: { partner: { key: "partner_id", manages: "organization" } },
        subject: (p: Principal) => p,
      }),
    ).toThrow(/manages/u);
  });

  it("rejects manages naming a non-root scope", () => {
    expect(() =>
      definePolicy(permissions, {
        scopes: {
          organization: { key: "organization_id" },
          customer: { key: "customer_id", within: "organization" },
          partner: { key: "partner_id", manages: "customer" },
        },
        subject: (p: Principal) => p,
      }),
    ).toThrow(/manages/u);
  });

  it("rejects both manages and within on one scope", () => {
    expect(() =>
      definePolicy(permissions, {
        scopes: {
          organization: { key: "organization_id" },
          partner: {
            key: "partner_id",
            within: "organization",
            manages: "organization",
          },
        },
        subject: (p: Principal) => p,
      }),
    ).toThrow(/within/u);
  });

  it("rejects a scope sitting within a managing scope", () => {
    expect(() =>
      definePolicy(permissions, {
        scopes: {
          organization: { key: "organization_id" },
          partner: { key: "partner_id", manages: "organization" },
          subpartner: { key: "sub_id", within: "partner" },
        },
        subject: (p: Principal) => p,
      }),
    ).toThrow(/managing scope/u);
  });

  it("rejects an invalid support.kind", () => {
    expect(() =>
      definePolicy(permissions, {
        scopes: {
          organization: { key: "organization_id" },
          partner: {
            key: "partner_id",
            manages: "organization",
            support: { kind: "Reseller-Support" },
          },
        },
        subject: (p: Principal) => p,
      }),
    ).toThrow(/support\.kind/u);
  });

  it("does not alias team to a managing scope declared second", () => {
    const two = definePolicy(permissions, {
      scopes: {
        organization: { key: "organization_id" },
        partner: { key: "partner_id", manages: "organization" },
      },
      subject: (p: Principal) => p,
    });
    const scopes = scopeList(two.scopes);
    expect(resolveScope(scopes, "tenant")).toBe("organization");
    expect(resolveScope(scopes, "team")).toBeUndefined();
    expect(resolveScope(scopes, "partner")).toBe("partner");
  });

  it("treats partner memberships as outside the tenant tree", () => {
    const scopes = scopeList(policy.scopes);
    const membership = { scope: "partner", id: "P1", roles: ["partner_owner"] };
    expect(tenantOf(membership, scopes)).toBeUndefined();
    expect(activeFor(membership, scopes, "T1")).toBe(true);
    expect(activeFor(membership, scopes, undefined)).toBe(true);
  });
});

describe("managing scope: policy matrix", () => {
  it("enforces separation, partner rows, interactiveOnly, narrowing and forbid", async () => {
    const report = await policyMatrix(policy, {
      exhaustive: false,
      snapshot: true,
      subjects: {
        pat,
        sam,
        samDelegated,
        uma,
        umaInT3,
        umaResellerSession,
        umaPlatformSession,
      },
      fixtures: {
        managedT1: { id: "T1", partner_id: "P1" },
        managedT2: { id: "T2", partner_id: "P1" },
        unmanagedT3: { id: "T3", partner_id: null },
        invT1: { id: "inv-1", organization_id: "T1" },
        invT3: { id: "inv-3", organization_id: "T3" },
        orgT1: { id: "T1", organization_id: "T1" },
        partnerP1: { id: "u-1", partner_id: "P1" },
      },
      matrix: {
        "partner.tenant.read": {
          managedT1: { pat: "granted", sam: "granted", uma: "denied" },
          managedT2: { pat: "granted", sam: "granted", uma: "denied" },
          unmanagedT3: { pat: "denied", sam: "denied", uma: "denied" },
        },
        "partner.user.impersonate": {
          partnerP1: { pat: "granted", sam: "granted", samDelegated: "denied" },
        },
        "invoice.read": {
          invT1: {
            pat: "denied",
            uma: "granted",
            umaResellerSession: "granted",
            umaPlatformSession: "granted",
          },
          invT3: {
            pat: "denied",
            uma: "denied",
            umaInT3: "granted",
            umaResellerSession: "denied",
            umaPlatformSession: "denied",
          },
        },
        "invoice.update": {
          invT1: { pat: "denied", umaResellerSession: "granted" },
          invT3: { umaResellerSession: "denied" },
        },
        "billing.manage": {
          orgT1: {
            pat: "denied",
            uma: "granted",
            umaResellerSession: "denied",
            umaPlatformSession: "granted",
          },
        },
        "organization.delete": {
          orgT1: { uma: "granted", umaResellerSession: "denied" },
        },
        "apiKey.create": {
          orgT1: { uma: "granted", umaResellerSession: "denied" },
        },
        "dataExport.create": {
          orgT1: { uma: "granted", umaResellerSession: "denied" },
        },
        "auditLog.reveal": {
          orgT1: { uma: "granted", umaResellerSession: "denied" },
        },
        "platform.audit": {
          uma: "granted",
          umaResellerSession: "denied",
          umaPlatformSession: "denied",
        },
      },
    });
    const failures = report.cells
      .filter((cell) => cell.failures.length > 0)
      .map((cell) => `${cell.name}: ${cell.failures.join("; ")}`);
    expect(failures).toStrictEqual([]);
  });
});

describe("managing scope: assignment rules (decideRoleChange)", () => {
  it("lets partner_owner assign partner_admin and partner_support inside P1 only", () => {
    const permdock = getPermDockSync(policy, pat);
    const okAdmin = decideRoleChange(permdock, {
      kind: "assign",
      role: "partner_admin",
      scope: "partner",
      id: "P1",
      target: { id: "ada", roles: [] },
      holders: 0,
    });
    expect(okAdmin.outcome).toBe("granted");

    const okSupport = decideRoleChange(permdock, {
      kind: "assign",
      role: "partner_support",
      scope: "partner",
      id: "P1",
      target: { id: "sam", roles: [] },
      holders: 0,
    });
    expect(okSupport.outcome).toBe("granted");

    const noOwner = decideRoleChange(permdock, {
      kind: "assign",
      role: "partner_owner",
      scope: "partner",
      id: "P1",
      target: { id: "ada", roles: [] },
      holders: 1,
    });
    expect(noOwner).toMatchObject({
      outcome: "denied",
      denials: [expect.objectContaining({ reason: "not-assignable-by" })],
    });

    const wrongPartner = decideRoleChange(permdock, {
      kind: "assign",
      role: "partner_admin",
      scope: "partner",
      id: "P2",
      target: { id: "ada", roles: [] },
      holders: 0,
    });
    expect(wrongPartner).toMatchObject({
      outcome: "denied",
      denials: [expect.objectContaining({ reason: "not-assignable-by" })],
    });
  });

  it("lets platform_admin assign partner_owner at any partner without holding membership there", () => {
    const permdock = getPermDockSync(policy, rootUser);
    const okOwner = decideRoleChange(permdock, {
      kind: "assign",
      role: "partner_owner",
      scope: "partner",
      id: "P1",
      target: { id: "pat", roles: [] },
      holders: 0,
    });
    expect(okOwner.outcome).toBe("granted");

    const noAdmin = decideRoleChange(permdock, {
      kind: "assign",
      role: "partner_admin",
      scope: "partner",
      id: "P1",
      target: { id: "ada", roles: [] },
      holders: 0,
    });
    expect(noAdmin).toMatchObject({
      outcome: "denied",
      denials: [expect.objectContaining({ reason: "not-assignable-by" })],
    });

    const lastOwner = decideRoleChange(permdock, {
      kind: "revoke",
      role: "partner_owner",
      scope: "partner",
      id: "P1",
      target: { id: "pat", roles: ["partner_owner"] },
      holders: 1,
    });
    expect(lastOwner).toMatchObject({
      outcome: "denied",
      denials: [expect.objectContaining({ reason: "last-holder" })],
    });
  });
});

describe("managing scope: custom roles", () => {
  const partnerCustomRoles: readonly CustomRole[] = [
    {
      name: "partner_ops",
      scope: "partner",
      tenant: "P1",
      grants: [
        { permission: "partner.tenant.read" },
        { permission: "invoice.read" },
      ],
    },
  ];

  it("caps partner custom roles by the built-in partner ceiling and scopes them to the partner", () => {
    const ops: Principal = {
      id: "ops",
      memberships: [{ scope: "partner", id: "P1", roles: ["partner_ops"] }],
    };
    const permdock = getPermDockSync(policy, ops, {
      customRoles: memoryCustomRoleSource(partnerCustomRoles),
    });
    expect(
      permdock.can(permissions.partner.tenant.read, {
        id: "T1",
        partner_id: "P1",
      }),
    ).toBe(true);
    expect(
      permdock.can(permissions.partner.tenant.read, {
        id: "T3",
        partner_id: "P2",
      }),
    ).toBe(false);
    expect(
      permdock.can(permissions.invoice.read, {
        id: "inv-1",
        organization_id: "T1",
      }),
    ).toBe(false);

    const snap = permdock.snapshot();
    if (snap instanceof Promise) {
      throw new TypeError("expected sync snapshot");
    }
    const client = fromSnapshot(parseSnapshot(JSON.stringify(snap)));
    expect(
      client.can(permissions.partner.tenant.read, {
        id: "T1",
        partner_id: "P1",
      }),
    ).toBe(true);
    expect(
      client.can(permissions.invoice.read, {
        id: "inv-1",
        organization_id: "T1",
      }),
    ).toBe(false);
  });

  it("decides custom role saves at the partner scope", () => {
    const permdock = getPermDockSync(policy, pat);
    const ok = decideCustomRole(permdock, {
      name: "partner_reader",
      scope: "partner",
      tenant: "P1",
      grants: [{ permission: "partner.tenant.read" }],
    });
    expect(ok.outcome).toBe("granted");

    const outsidePartner = decideCustomRole(permdock, {
      name: "partner_reader",
      scope: "partner",
      tenant: "P2",
      grants: [{ permission: "partner.tenant.read" }],
    });
    expect(outsidePartner.outcome).toBe("denied");

    const outsideCeiling = decideCustomRole(permdock, {
      name: "partner_grabby",
      scope: "partner",
      tenant: "P1",
      grants: [{ permission: "invoice.read" }],
    });
    expect(outsideCeiling.outcome).toBe("denied");
  });
});
