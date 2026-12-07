import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";

export const permissions = definePermissions({
  invoice: resource({
    id: "id",
    actions: ["read", "create", "update", "delete"],
    relations: { org: { field: "organization_id", memberOf: "organization" } },
  }),
  document: resource({
    id: "id",
    actions: ["read", "create", "update", "delete"],
    relations: { org: { field: "organization_id", memberOf: "organization" } },
  }),
});

const { invoice, document } = permissions;

export const policy = definePolicy(permissions, {
  scopes: { organization: { key: "organization_id" } },
  roles: [
    role("viewer", [allow(invoice.read), allow(document.read)], {
      on: "organization",
    }),
    role(
      "owner",
      [
        allow(invoice.read),
        allow(invoice.create),
        allow(invoice.update),
        allow(invoice.delete),
        allow(document.read),
        allow(document.create),
        allow(document.update),
        allow(document.delete),
      ],
      { on: "organization" },
    ),
  ],
  subject: () => null,
});
