import { definePermissions, resource } from "permdock";
import { z } from "zod";

export const Invoice = z.object({
  id: z.string(),
  orgId: z.string(),
  docstatus: z.number().int(),
  title: z.string(),
  amount: z.number().int(),
  lines: z.string(),
  paymentReference: z.string().nullable(),
});

export const Employee = z.object({
  id: z.string(),
  orgId: z.string(),
  name: z.string(),
  salary: z.number().int(),
});

export const permissions = definePermissions({
  invoice: resource(Invoice, {
    actions: ["read", "update", "create"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  employee: resource(Employee, {
    actions: ["read", "update"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
