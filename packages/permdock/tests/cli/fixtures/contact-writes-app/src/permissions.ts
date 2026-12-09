import { definePermissions, resource } from "permdock";
import { z } from "zod";

export const Booking = z.object({
  id: z.string(),
  customer_id: z.string(),
  user_id: z.string(),
  status: z.string(),
});

export const permissions = definePermissions({
  booking: resource(Booking, {
    actions: ["read", "update", "delete"],
    collection: ["list"],
    relations: { customer: { field: "customer_id", memberOf: "customer" } },
  }),
});
