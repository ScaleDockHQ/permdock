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
 * Legal entities and branches beside the organization: an accountant holds one
 * legal entity, a branch manager one branch, and bills reach their branch
 * through the customer and its site.
 */
const Invoice = z.object({
  id: z.string(),
  organization_id: z.string(),
  legal_entity_id: z.string(),
});

const Bill = z.object({
  id: z.string(),
  organization_id: z.string(),
  branch_id: z.string(),
});

export const permissions = definePermissions({
  invoice: resource(Invoice, {
    id: "id",
    actions: ["read"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
      entity: { field: "legal_entity_id", memberOf: "legal_entity" },
    },
  }),
  bill: resource(Bill, {
    id: "id",
    actions: ["read"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
      branch: { field: "branch_id", memberOf: "branch" },
    },
  }),
});

export const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organization_id" },
    legal_entity: { key: "legal_entity_id", within: "organization" },
    branch: { key: "branch_id", within: "organization" },
  },
  subject: (user: Principal | null) => user,
  roles: [
    role("admin", [allow(permissions.invoice.read)], { on: "organization" }),
    role("accountant", [allow(permissions.invoice.read)], {
      on: "legal_entity",
    }),
    role("manager", [allow(permissions.bill.read)], { on: "branch" }),
  ],
});
