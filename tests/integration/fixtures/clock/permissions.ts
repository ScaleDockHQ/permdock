import { definePermissions, defineRoles, resource } from "permdock";
import { z } from "zod";

export const Booking = z.object({ id: z.string(), startsAt: z.iso.datetime() });

export const Invoice = z.object({ id: z.string(), retainUntil: z.iso.date() });

export const permissions = definePermissions({
  booking: resource(Booking, { id: "id", actions: ["read", "update"] }),
  invoice: resource(Invoice, { id: "id", actions: ["read", "delete"] }),
});

export const roles = defineRoles({ customer: {}, clerk: {} });
