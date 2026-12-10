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

// Every column but orgId and body is filled in by the database: an identity,
// a volatile default, a serial and a clock default.
export const Note = z.object({
  seq: z.number().int(),
  id: z.string(),
  orgId: z.string(),
  body: z.string(),
  ticket: z.number().int(),
  stampedAt: z.string(),
});

// number draws from a sequence the column does not own and code from an
// allocator that writes a row: neither default may run twice.
export const Voucher = z.object({
  id: z.string(),
  orgId: z.string(),
  body: z.string(),
  number: z.number().int(),
  code: z.string(),
});

export const permissions = definePermissions({
  invoice: resource(Invoice, {
    actions: ["read", "update", "create"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  note: resource(Note, {
    actions: ["read", "create"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  voucher: resource(Voucher, {
    actions: ["create"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  employee: resource(Employee, {
    actions: ["read", "update"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
