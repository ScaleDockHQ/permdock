import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Principal } from "../../src/index.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  getPermDockSync,
  memoryCustomRoleSource,
  resource,
  role,
} from "../../src/index.ts";
import { describePolicy } from "../../src/testing/describe-policy.ts";

const permissions = definePermissions({
  file: resource(
    z.object({
      id: z.string(),
      org: z.string(),
      team: z.string(),
      locked: z.boolean(),
    }),
    {
      id: "id",
      actions: ["read"],
      relations: {
        org: { field: "org", memberOf: "organisation" },
        team: { field: "team", memberOf: "group" },
      },
    },
  ),
});
const { read } = permissions.file;
const policy = definePolicy(permissions, {
  scopes: {
    organisation: { key: "org" },
    group: { key: "team", within: "organisation" },
  },
  subject: (user: Principal) => user,
  roles: [
    role("reader", [allow(read)], { on: "group", assignable: true }),
    role("restricted", [allow(read), deny(read, { where: { locked: true } })], {
      on: "group",
      assignable: true,
    }),
  ],
});
const options = {
  customRoles: memoryCustomRoleSource([
    { name: "local", tenant: "B", scope: "group", includes: ["reader"] },
    {
      name: "local",
      tenant: "A",
      scope: "group",
      id: "one",
      includes: ["reader"],
    },
    { name: "limit", tenant: "A", scope: "group", includes: ["restricted"] },
  ]),
};
const first = {
  scope: "group",
  id: "one",
  within: { organisation: "A" },
  roles: ["local"],
};
const user = {
  id: "u",
  tenant: "A",
  memberships: [
    { ...first, within: { organisation: "B" } },
    { ...first, id: "two" },
    first,
    { ...first, roles: ["limit"] },
  ],
};
const open = { id: "f", org: "A", team: "one", locked: false };
const locked = { ...open, locked: true };
const other = { ...locked, org: "B" };
const second = { ...open, team: "two" };

describePolicy(policy, {
  options,
  subjects: { a: user, b: { ...user, tenant: "B" } },
  fixtures: { open, locked, other, second },
  matrix: {
    [read.key]: {
      open: { a: "granted", b: "denied" },
      locked: { a: "denied", b: "denied" },
      other: { a: "denied", b: "granted" },
      second: { a: "denied", b: "denied" },
    },
  },
});

describe("custom role membership selection", () => {
  it("keeps selection, grant order, later denies and validation on warm checks", () => {
    const instance = getPermDockSync(policy, user, options);
    const one = instance.within("group", "one");
    expect(one.decide(read, open)).toMatchObject({
      outcome: "granted",
      matched: { role: "local" },
    });
    expect(instance.within("group", "two").can(read, open)).toBe(false);
    expect(instance.tenant("B").can(read, other)).toBe(true);
    expect(one.decide(read, locked)).toMatchObject({
      outcome: "denied",
      denials: [{ role: "limit", reason: "deny" }],
    });
    expect(
      one.filter(
        read,
        [open, { ...open, id: 4 }, locked, other, second, open],
        { trusted: false },
      ),
    ).toStrictEqual([open, open]);
  });

  it("rechecks expiry even after selecting the same owner and team", () => {
    const instance = getPermDockSync(
      policy,
      {
        ...user,
        memberships: [
          { ...first, roles: [] },
          { ...first, within: { organisation: "B" } },
          { ...first, expiresAt: 2 },
        ],
      },
      options,
    ).within("group", "one");
    const now = { epochMilliseconds: 1000 };
    expect(instance.can(read, open, { now })).toBe(true);
    now.epochMilliseconds = 2000;
    expect(instance.decide(read, open, { now })).toMatchObject({
      outcome: "denied",
      denials: expect.arrayContaining([
        expect.objectContaining({
          role: "local",
          reason: "expired-membership",
        }),
      ]),
    });
  });
});
