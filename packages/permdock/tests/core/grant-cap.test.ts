import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { RoleBinding } from "../../src/core/policy-types.ts";

import { allow, deny } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";

const Quote = z.object({
  id: z.string(),
  ownerId: z.string(),
  discount: z.number(),
  status: z.string(),
});

const permissions = definePermissions({
  quote: resource(Quote, {
    id: "id",
    actions: ["read", "update"],
    collection: ["create"],
  }),
});

const hardCap = role("rep", [
  allow(permissions.quote.update, { cap: { field: "discount", max: 10 } }),
  allow(permissions.quote.read),
]);

const softCap = role("lead", [
  allow(permissions.quote.update, {
    cap: { field: "discount", max: 10, above: "human" },
  }),
]);

const withWhere = role("owner", [
  allow(permissions.quote.update, {
    where: { status: "draft" },
    cap: { field: "discount", max: 10, above: "human" },
  }),
]);

const creator = role("creator", [
  allow(permissions.quote.create, { cap: { field: "discount", max: 5 } }),
]);

function permdockFor(roles: readonly RoleBinding[], name: string) {
  const policy = definePolicy(permissions, {
    roles,
    subject: (user: {
      readonly id: string;
      readonly roles: readonly string[];
    }) => user,
  });
  return getPermDockSync(policy, { id: "u1", roles: [name] });
}

const quote = (discount: number, status = "draft") => ({
  id: "q1",
  ownerId: "u1",
  discount,
  status,
});

const edit = (from: number, to: number, status = "draft") => ({
  current: quote(from, status),
  next: quote(to, status),
});

describe("grant cap", () => {
  it("grants a write whose field stays within the limit and denies one above it", () => {
    const permdock = permdockFor([hardCap], "rep");
    expect(permdock.decide(permissions.quote.update, edit(2, 10)).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(permissions.quote.update, edit(2, 11)).outcome).toBe(
      "denied",
    );
    // the limit reads the row the write produces, so lowering an over-limit value is allowed
    expect(permdock.decide(permissions.quote.update, edit(30, 4)).outcome).toBe(
      "granted",
    );
    expect(permdock.can(permissions.quote.read, quote(50))).toBe(true);
  });

  it("falls back to the approval named by above", () => {
    const permdock = permdockFor([softCap], "lead");
    expect(permdock.decide(permissions.quote.update, edit(2, 8)).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(permissions.quote.update, edit(2, 25)).outcome).toBe(
      "approval-required",
    );
  });

  it("keeps where on the current row and a where-only update check on the next row", () => {
    const permdock = permdockFor([withWhere], "owner");
    expect(permdock.decide(permissions.quote.update, edit(1, 3)).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(permissions.quote.update, edit(1, 40)).outcome).toBe(
      "approval-required",
    );
    // not a draft: neither the within nor the above grant applies
    expect(
      permdock.decide(permissions.quote.update, edit(1, 3, "sent")).outcome,
    ).toBe("denied");
    // moving the row out of draft is refused by the where, as without a cap
    expect(
      permdock.decide(permissions.quote.update, {
        current: quote(1),
        next: quote(1, "sent"),
      }).outcome,
    ).toBe("denied");
  });

  it("limits a create through the next row", () => {
    const permdock = permdockFor([creator], "creator");
    expect(permdock.decide(permissions.quote.create, quote(5)).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(permissions.quote.create, quote(6)).outcome).toBe(
      "denied",
    );
  });

  it("fails closed when the field is missing from the written row", () => {
    const permdock = permdockFor([softCap], "lead");
    const bare = { id: "q1", ownerId: "u1", status: "draft" };
    expect(
      permdock.decide(permissions.quote.update, {
        current: quote(1),
        // SAFETY: a deliberately incomplete row, which the cap must not let through.
        next: bare as unknown as ReturnType<typeof quote>,
      }).outcome,
    ).toBe("denied");
  });

  it("expands into portable grants, so RLS and the in-process check agree", () => {
    const built = allow(permissions.quote.update, {
      cap: { field: "discount", max: 10, above: "human" },
    });
    expect(Array.isArray(built)).toBe(true);
    // SAFETY: two options on an update permission always return a list of two grants.
    const grants = built as readonly {
      readonly portable: boolean;
      readonly check?: unknown;
      readonly approval?: unknown;
    }[];
    expect(grants).toHaveLength(2);
    expect(grants.every((grant) => grant.portable)).toBe(true);
    expect(grants[0]?.check).toStrictEqual({
      op: "lte",
      field: "discount",
      value: 10,
    });
    expect(grants[1]?.check).toStrictEqual({
      op: "gt",
      field: "discount",
      value: 10,
    });
    expect(grants[1]?.approval).toBe("human");
  });

  it("rejects a malformed cap, a read action, a second approval and a deny", () => {
    expect(() =>
      allow(permissions.quote.update, {
        cap: { field: "discount", max: Number.NaN },
      }),
    ).toThrow(/cap on 'quote.update'/u);
    expect(() =>
      allow(permissions.quote.update, {
        // SAFETY: an empty field name is the malformed input under test.
        cap: { field: "" as "discount", max: 1 },
      }),
    ).toThrow(/cap on 'quote.update'/u);
    expect(() =>
      allow(permissions.quote.read, { cap: { field: "discount", max: 1 } }),
    ).toThrow(/writes nothing/u);
    expect(() =>
      allow(permissions.quote.update, {
        approval: "human",
        cap: { field: "discount", max: 1, above: "human" },
      }),
    ).toThrow(/drop 'approval'/u);
    expect(() =>
      deny(permissions.quote.update, { cap: { field: "discount", max: 1 } }),
    ).toThrow(/allow only/u);
  });
});
