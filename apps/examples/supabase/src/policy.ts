import type { Principal } from "permdock";

import { allow, definePolicy, role } from "permdock";

import { permissions } from "./permissions.ts";

const { project } = permissions;

/**
 * Three roles per organization: an owner manages everything, a member edits
 * projects, a viewer reads them. Every organization keeps an owner.
 */
export const policy = definePolicy(permissions, {
  scopes: { organization: { key: "organization_id" } },
  roles: [
    role("owner", [allow(project)], {
      on: "organization",
      min: 1,
      assigns: ["owner", "member", "viewer"],
    }),
    role(
      "member",
      [
        allow(project.read),
        allow(project.list),
        allow(project.create),
        allow(project.update),
      ],
      { on: "organization" },
    ),
    role("viewer", [allow(project.read), allow(project.list)], {
      on: "organization",
    }),
  ],
  subject: (user: Principal | null) => user,
});
