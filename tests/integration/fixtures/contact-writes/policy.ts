import type { Principal } from "permdock";

import {
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  principal,
  resource,
  role,
} from "permdock";
import { z } from "zod";

/**
 * A user reads and changes their own bookings. A portal contact holds no
 * membership row for them: it reads its own bookings and changes one only as a
 * signer of the booking's customer.
 */
export const permissions = definePermissions({
  booking: resource(
    z.object({
      id: z.string(),
      customer_id: z.string(),
      user_id: z.string(),
      status: z.string(),
    }),
    {
      id: "id",
      actions: ["read", "update", "delete"],
      relations: { customer: { field: "customer_id", memberOf: "customer" } },
    },
  ),
});

const { booking } = permissions;

export const policy = definePolicy(permissions, {
  scopes: { customer: { key: "customer_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role("signer", [allow(booking.update)], {
      on: "customer",
      for: ["contact"],
    }),
  ],
  grants: [
    allow([booking.read, booking.update, booking.delete], {
      to: authenticated(),
      where: { user_id: principal.id },
    }),
  ],
});
