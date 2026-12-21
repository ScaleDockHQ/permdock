import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { LimitStore } from "../../src/core/interfaces.ts";

import { allow } from "../../src/core/grant-builders.ts";
import { limits, memoryLimitStore } from "../../src/core/limits.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";

const Report = z.object({ id: z.string() });

const permissions = definePermissions({
  report: resource(Report, { id: "id", actions: ["export", "delete"] }),
});

const report = { id: "r1" };

const policy = definePolicy(permissions, {
  roles: [
    role("member", [
      allow(permissions.report.export, { limit: { count: 2, per: 3600 } }),
    ]),
  ],
  subject: (user: { readonly id: string; readonly roles: readonly string[] }) =>
    user,
});

function member(counter: LimitStore) {
  return getPermDockSync(
    policy,
    { id: "u1", roles: ["member"] },
    { limits: limits(counter) },
  );
}

describe("alternatives on a denial", () => {
  it("lists only the current resource in declaration order and checks grants again", () => {
    const relations = { org: { field: "org", memberOf: "tenant" } };
    const p = definePermissions({
      nested: {
        file: resource({
          name: "document",
          actions: ["view", "edit"],
          collection: ["create", "export"],
          relations,
        }),
      },
      folder: resource({ actions: ["view", "edit"], relations }),
    });
    const { file } = p.nested;
    const scoped = definePolicy(p, {
      subject: () => ({
        id: "u",
        tenant: "A",
        memberships: [
          { scope: "tenant", id: "A", roles: ["reader"] },
          { scope: "tenant", id: "A", roles: ["author"], expiresAt: 2 },
        ],
      }),
      scopes: { tenant: { key: "org" } },
      roles: [
        role("author", [allow(file.create)], { on: "tenant" }),
        role("reader", [allow(file.view), allow(p.folder.view)], {
          on: "tenant",
        }),
      ],
    });
    const pd = getPermDockSync(scoped, { id: "u" });
    const now = { epochMilliseconds: 1000 };
    expect(pd.decide(file.edit, undefined, { now })).toMatchObject({
      alternatives: [file.view, file.create],
    });
    now.epochMilliseconds = 2000;
    expect(pd.decide(file.export, undefined, { now })).toMatchObject({
      alternatives: [file.view],
    });
    expect(pd.decide(p.folder.edit, undefined, { now })).toMatchObject({
      alternatives: [p.folder.view],
    });
  });

  it("lists a quota grant as an alternative without spending its quota", async () => {
    const permdock = member(memoryLimitStore());
    const denied = permdock.decide(permissions.report.delete, report);
    expect(denied).toMatchObject({
      outcome: "denied",
      alternatives: [expect.objectContaining({ key: "report.export" })],
    });
    permdock.decide(permissions.report.delete, report);
    expect(permdock.decide(permissions.report.export, report).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(permissions.report.export, report).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(permissions.report.export, report).outcome).toBe(
      "denied",
    );
  });

  it("skips alternatives for can, which only reads the outcome", async () => {
    let reads = 0;
    const store = memoryLimitStore();
    const counting: LimitStore = {
      consume: (input) => store.consume(input),
      remaining: (input) => {
        reads += 1;
        return store.remaining(input);
      },
    };
    const permdock = member(counting);
    expect(permdock.can(permissions.report.delete, report)).toBe(false);
    expect(reads).toBe(0);
  });
});
