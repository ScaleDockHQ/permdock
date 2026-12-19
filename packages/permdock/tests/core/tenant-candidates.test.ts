import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Principal } from "../../src/index.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  getPermDockSync,
  resource,
  role,
} from "../../src/index.ts";
import { describePolicy } from "../../src/testing/describe-policy.ts";

const permissions = definePermissions({
  order: resource(
    z.object({ id: z.string(), org: z.string(), locked: z.boolean() }),
    {
      id: "id",
      actions: ["read"],
      relations: { org: { field: "org", memberOf: "organisation" } },
      audit: { reads: "logged", purposes: ["billing"] },
    },
  ),
});
const { read } = permissions.order;
const policy = definePolicy(permissions, {
  scopes: { organisation: { key: "org" } },
  subject: (user: Principal | null) => user,
  roles: [
    role("reader", [allow(read)], { on: "organisation" }),
    role("restricted", [deny(read, { where: { locked: true } })], {
      on: "organisation",
    }),
  ],
});
const memberships = [
  { scope: "organisation", id: "B", roles: ["reader"] },
  { scope: "organisation", id: "A", roles: ["reader"] },
  { scope: "organisation", id: "A", roles: ["restricted"] },
];
const user = { id: "u", memberships, tenant: "A" };
const open = { id: "1", org: "A", locked: false };
const closed = { id: "2", org: "A", locked: true };
const other = { id: "3", org: "B", locked: true };

describePolicy(policy, {
  snapshot: true,
  subjects: { a: user, b: { ...user, tenant: "B" } },
  fixtures: { open, closed, other },
  matrix: {
    [read.key]: {
      open: { a: "granted", b: "denied" },
      closed: { a: "denied", b: "denied" },
      other: { a: "denied", b: "granted" },
    },
  },
});

describe("tenant-scoped candidates", () => {
  it("checks the row, late deny and validation before logging each filtered read", () => {
    const instance = getPermDockSync(policy, user);
    const events: unknown[] = [];
    instance.on("decision", (event) => {
      events.push(event);
    });
    const rows = [open, closed, other, { ...open, id: 4 }, open];
    expect(instance.filter(read, rows, { trusted: false })).toStrictEqual([
      open,
      open,
    ]);
    expect(events).toMatchObject([
      { outcome: "granted", audit: "read", resource: { id: "1" } },
      { outcome: "denied" },
      { outcome: "denied" },
      { outcome: "denied" },
      { outcome: "granted", audit: "read", resource: { id: "1" } },
      {
        call: "filter",
        counts: { granted: 2, denied: 3, approvalRequired: 0 },
      },
    ]);
    expect(instance.tenant("B").filter(read, [open, other])).toStrictEqual([
      other,
    ]);
  });

  it("keeps expiry evidence outside the active tenant", () => {
    const instance = getPermDockSync(policy, {
      ...user,
      memberships: [
        { scope: "organisation", id: "A", roles: [] },
        { scope: "organisation", id: "B", roles: ["reader"], expiresAt: 2 },
      ],
    });
    const now = { epochMilliseconds: 1000 };
    expect(instance.decide(read, open, { now })).toMatchObject({
      denials: [{ reason: "no-membership" }],
    });
    now.epochMilliseconds = 2000;
    expect(instance.decide(read, open, { now })).toMatchObject({
      denials: [{ reason: "expired-membership" }],
    });
  });

  it("checks expiry again when the clock changes between two identical rows", () => {
    const temporary = getPermDockSync(policy, {
      ...user,
      memberships: [
        { scope: "organisation", id: "B", roles: ["reader"] },
        { scope: "organisation", id: "A", roles: [] },
        { scope: "organisation", id: "A", roles: ["reader"], expiresAt: 2 },
      ],
    });
    const now = { epochMilliseconds: 1000 };
    temporary.on("decision", () => {
      now.epochMilliseconds = 2000;
    });
    expect(temporary.filter(read, [open, open], { now })).toStrictEqual([open]);
  });
});
