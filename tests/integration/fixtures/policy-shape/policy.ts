import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";

export const permissions = definePermissions({
  doc: resource({
    id: "id",
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const { doc } = permissions;

export const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role("member", [allow(doc.read)], { on: "tenant", assignable: true }),
    role("editor", [allow([doc.read, doc.update])], {
      on: "tenant",
      assignable: true,
    }),
  ],
  subject: () => null,
});
