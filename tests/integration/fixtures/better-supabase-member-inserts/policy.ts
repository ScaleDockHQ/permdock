import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";

/**
 * Owners and admins seat existing users directly: `member.add` answers the
 * organizations block's `insertMember`. Owners assign every role, admins assign
 * members, members assign nothing and seat no one.
 */
export const permissions = definePermissions({
  job: resource({
    id: "id",
    actions: ["read"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  member: resource({
    collection: {
      add: { answers: ["blocks.organizations.insertMember"] },
      assignRole: { manageRoles: true },
    },
  }),
});

const { job, member } = permissions;

export const policy = definePolicy(permissions, {
  roles: [
    role("owner", [allow([job.read, member.add])], {
      on: "tenant",
      assigns: ["owner", "admin", "member"],
    }),
    role("admin", [allow([job.read, member.add])], {
      on: "tenant",
      assigns: ["member"],
    }),
    role("member", [allow(job.read)], { on: "tenant" }),
  ],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
