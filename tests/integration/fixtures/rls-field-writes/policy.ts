import { allow, authenticated, definePolicy, deny, role } from "permdock";

import { permissions } from "./permissions.ts";

const { invoice, employee, note, voucher } = permissions;

export const policy = definePolicy(permissions, {
  roles: [
    role(
      "owner",
      [
        allow([invoice.read, invoice.update, employee.read, employee.update]),
        allow(voucher.create),
      ],
      { on: "tenant" },
    ),
    // Drafts take every column; a submitted invoice is read-only for every role.
    role("accountant", [allow([invoice.read, invoice.update])], {
      on: "tenant",
    }),
    // Frappe's "allow on submit": a submitted invoice takes only the payment reference.
    role(
      "cashier",
      [
        allow(invoice.read),
        allow(invoice.update, {
          where: { docstatus: 1 },
          fields: ["paymentReference"],
        }),
      ],
      { on: "tenant" },
    ),
    // A clerk opens a draft: it sets the key, the tenant and the content, never the status.
    role(
      "clerk",
      [
        allow(invoice.create, {
          fields: ["id", "orgId", "title", "amount", "lines"],
        }),
        allow(note.read),
        allow(note.create, { fields: ["orgId", "body"] }),
        allow(voucher.create, { fields: ["id", "orgId", "body"] }),
      ],
      { on: "tenant" },
    ),
    role(
      "planner",
      [
        allow(employee.read, { fields: ["id", "orgId", "name"] }),
        allow(employee.update, { fields: ["name"] }),
      ],
      { on: "tenant" },
    ),
    role("hr", [allow([employee.read, employee.update])], { on: "tenant" }),
  ],
  grants: [
    deny(invoice.update, {
      to: authenticated(),
      where: { docstatus: 1 },
      fields: ["amount", "lines"],
    }),
  ],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
