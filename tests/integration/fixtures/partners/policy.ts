import {
  actor,
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";

export const permissions = definePermissions({
  invoice: resource({
    actions: ["read", "create", "update"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  billing: resource({
    actions: ["manage"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  platform: resource({ actions: ["audit"] }),
  partner: {
    tenant: resource({
      actions: ["read"],
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    member: resource({
      actions: ["manage"],
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
    user: resource({
      actions: { impersonate: { interactiveOnly: true } },
      relations: { partner: { field: "partner_id", memberOf: "partner" } },
    }),
  },
});

export const policy = definePolicy(permissions, {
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
      "org_member",
      [
        allow(permissions.invoice.read),
        allow(permissions.invoice.create),
        allow(permissions.invoice.update),
      ],
      { on: "organization" },
    ),
    role(
      "org_owner",
      [
        allow(permissions.invoice.read),
        allow(permissions.invoice.create),
        allow(permissions.invoice.update),
        allow(permissions.billing.manage),
      ],
      { on: "organization", assigns: ["org_member"] },
    ),
    role(
      "partner_owner",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.member.manage),
        allow(permissions.partner.user.impersonate),
      ],
      { on: "partner", assigns: ["partner_admin", "partner_support"] },
    ),
    role(
      "partner_admin",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.member.manage),
      ],
      { on: "partner", assigns: ["partner_support"] },
    ),
    role(
      "partner_support",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.user.impersonate),
      ],
      { on: "partner" },
    ),
    role("platform_auditor", [allow(permissions.platform.audit)]),
    role("platform_admin", [allow(permissions.platform.audit)], {
      assigns: ["partner_owner"],
    }),
  ],
  delegations: [
    {
      from: authenticated(),
      to: actor("support"),
      permissions: [
        permissions.invoice,
        permissions.billing,
        permissions.platform,
      ],
    },
    {
      from: authenticated(),
      to: actor("agent"),
      permissions: [permissions.invoice.read, permissions.invoice.update],
    },
  ],
  subject: () => null,
});
