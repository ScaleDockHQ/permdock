import type { Principal } from "../../src/index.ts";

import {
  allow,
  anyone,
  definePermissions,
  definePolicy,
  deny,
  principal,
  resource,
  role,
} from "../../src/index.ts";

export const permissions = definePermissions({
  /** The principal's own account: no scope partitions it. */
  account: resource({ self: true, actions: ["read", "update", "delete"] }),
  /** One row per member of a tenant, keyed by the principal's id. */
  profile: resource({
    self: true,
    id: "userId",
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  /** The same shape as `account`, without `self`. */
  user: resource({ actions: ["read", "update"] }),
});

export const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  subject: (user: Principal | null) => user,
  roles: [
    role(
      "member",
      [
        allow(permissions.profile.read),
        allow(permissions.profile.update, { where: { userId: principal.id } }),
      ],
      { on: "tenant" },
    ),
  ],
  grants: [
    allow(permissions.account.read, {
      to: anyone(),
      where: { id: principal.id },
    }),
    allow(permissions.account.update, {
      to: anyone(),
      where: { id: principal.id },
    }),
    allow(permissions.account.delete, {
      to: anyone(),
      where: { id: principal.id },
    }),
    deny(permissions.account.delete, {
      to: anyone(),
      where: { id: "u-locked" },
    }),
    allow(permissions.user.read, { to: anyone(), where: { id: principal.id } }),
    allow(permissions.user.update, {
      to: anyone(),
      where: { id: principal.id },
    }),
  ],
});

export const ada: Principal = {
  id: "u-ada",
  memberships: [{ scope: "tenant", id: "acme", roles: ["member"] }],
};

/** The policy denies deleting this account. */
export const locked: Principal = {
  id: "u-locked",
  memberships: [{ scope: "tenant", id: "acme", roles: ["member"] }],
};

export const rows: readonly unknown[] = [
  undefined,
  { id: "u-ada" },
  { id: "u-other" },
  { userId: "u-ada", orgId: "acme" },
  { userId: "u-other", orgId: "acme" },
  { userId: "u-ada", orgId: "globex" },
];
