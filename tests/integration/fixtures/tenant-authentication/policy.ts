import type { Principal } from "permdock";

import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";
import { z } from "zod";

/** Documents of an organization, readable by its members. */
export const permissions = definePermissions({
  doc: resource(z.object({ id: z.string(), org_id: z.string() }), {
    id: "id",
    actions: ["read"],
    relations: { org: { field: "org_id", memberOf: "org" } },
  }),
});

export const policy = definePolicy(permissions, {
  scopes: { org: { key: "org_id" } },
  subject: (user: Principal | null) => user,
  roles: [role("member", [allow(permissions.doc.read)], { on: "org" })],
});
