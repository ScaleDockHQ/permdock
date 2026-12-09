import type { Principal } from "permdock";

import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";
import { z } from "zod";

/**
 * Quotes belong to a customer. Staff hold `buyer`; a contact on the same
 * customer reads through `buyer` but only a dedicated `signer` may accept.
 */
export const permissions = definePermissions({
  quote: resource(
    z.object({ id: z.string(), customer_id: z.string(), status: z.string() }),
    {
      id: "id",
      actions: ["read", "update", "accept"],
      relations: { customer: { field: "customer_id", memberOf: "customer" } },
    },
  ),
});

export const policy = definePolicy(permissions, {
  scopes: { customer: { key: "customer_id" } },
  subject: (user: Principal | null) => user,
  roles: [
    role(
      "buyer",
      [allow(permissions.quote.read), allow(permissions.quote.update)],
      { on: "customer" },
    ),
    role("signer", [allow(permissions.quote.accept)], {
      on: "customer",
      for: ["contact"],
    }),
  ],
});
