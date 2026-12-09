import {
  allow,
  definePermissions,
  definePlans,
  definePolicy,
  defineRoles,
  plan,
  resource,
  role,
} from "permdock";
import { z } from "zod";

/**
 * A multi-brand SaaS: every organization member reads projects; only members of
 * an organization that holds the `stable` module reach horses.
 */
const Row = z.object({ id: z.string(), organization_id: z.string() });
const relations = {
  organization: { field: "organization_id", memberOf: "organization" },
} as const;

export const permissions = definePermissions({
  horse: resource(Row, { id: "id", actions: ["read", "create"], relations }),
  project: resource(Row, { id: "id", actions: ["read"], relations }),
});

export const plans = definePlans({ stable: {}, retail: {} });

const roles = defineRoles({ member: { on: "organization" } });

export const policy = definePolicy(
  { permissions, roles, plans },
  {
    scopes: { organization: { key: "organization_id" } },
    subject: () => null,
    roles: [
      role(
        roles.member,
        [
          allow(permissions.project.read),
          allow(permissions.horse.read, {
            to: [roles.member, plan(plans.stable)],
          }),
          allow(permissions.horse.create, {
            to: [roles.member, plan(plans.stable)],
          }),
        ],
        { on: "organization" },
      ),
    ],
  },
);
