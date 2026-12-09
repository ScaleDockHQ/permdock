import { z } from "zod";

import type { Principal } from "../../src/index.ts";

import {
  allow,
  definePermissions,
  definePlans,
  definePolicy,
  defineRoles,
  plan,
  resource,
  role,
} from "../../src/index.ts";

/**
 * Members of every organization read and write projects; only members of an
 * organization that holds the `stable` plan reach horses.
 */
const Horse = z.object({ id: z.string(), organization_id: z.string() });
const Project = z.object({ id: z.string(), organization_id: z.string() });

export const permissions = definePermissions({
  horse: resource(Horse, {
    id: "id",
    actions: ["read", "create"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  project: resource(Project, {
    id: "id",
    actions: ["read"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

const plans = definePlans({ stable: {}, retail: {} });

const roles = defineRoles({ member: { on: "organization" } });

export const policy = definePolicy(
  { permissions, roles, plans },
  {
    scopes: { organization: { key: "organization_id" } },
    subject: (user: Principal | null) => user,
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
