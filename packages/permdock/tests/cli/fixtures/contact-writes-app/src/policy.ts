import { allow, authenticated, definePolicy, principal, role } from "permdock";

import { permissions } from "./permissions.ts";

const { booking } = permissions;

// A user reads and changes their own bookings; a contact only reads them,
// and changes one only as a signer of its customer.
export const policy = definePolicy(permissions, {
  scopes: { customer: { key: "customer_id" } },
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
  subject: () => null,
});
