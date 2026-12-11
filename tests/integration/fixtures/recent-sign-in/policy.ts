import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "permdock";
import { supabaseMfa, supabaseRecentSignIn } from "permdock/supabase";

export const permissions = definePermissions({
  organization: resource({
    id: "id",
    actions: { read: {}, update: {}, transferOwnership: {}, delete: {} },
    relations: { self: { field: "id", memberOf: "tenant" } },
  }),
});

const { organization } = permissions;

const roles = defineRoles({
  owner: { on: "tenant" },
  member: { on: "tenant" },
});

export const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { tenant: { key: "id" } },
    roles: [
      role(
        roles.owner,
        [
          allow([organization.read, organization.update]),
          allow(organization.transferOwnership, {
            to: [roles.owner, supabaseRecentSignIn({ maxAge: 600 })],
          }),
          allow(organization.delete, {
            to: [
              roles.owner,
              supabaseRecentSignIn({ maxAge: 600 }),
              supabaseMfa({ maxAge: 3600 }),
            ],
          }),
        ],
        { on: "tenant" },
      ),
      role(roles.member, [allow(organization.read)], { on: "tenant" }),
    ],
    subject: () => null,
  },
);
