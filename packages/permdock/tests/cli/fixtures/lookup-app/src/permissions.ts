import { definePermissions, resource } from "permdock";
import { z } from "zod";

export const Customer = z.object({
  id: z.string(),
  orgId: z.string(),
  name: z.string(),
  email: z.string(),
  balance: z.number().int(),
  archived: z.boolean(),
});

export const permissions = definePermissions({
  customer: resource(Customer, {
    actions: ["read", "lookup"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
