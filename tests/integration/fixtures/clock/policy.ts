import { allow, clock, definePolicy, deny, role } from "permdock";

import { permissions, roles } from "./permissions.ts";

export type User = { readonly id: string; readonly roles: readonly string[] };

export const policy = definePolicy(
  { permissions, roles },
  {
    roles: [
      role(roles.customer, [
        allow(permissions.booking.read),
        allow(permissions.booking.update, {
          where: { startsAt: { gt: clock.after("PT24H") } },
        }),
      ]),
      role(roles.clerk, [
        allow(permissions.invoice.read),
        allow(permissions.invoice.delete),
        deny(permissions.invoice.delete, {
          where: { retainUntil: { gt: clock.now() } },
          name: "fiscal-retention",
        }),
      ]),
    ],
    subject: (user: User) => ({ id: user.id, roles: [...user.roles] }),
  },
);
