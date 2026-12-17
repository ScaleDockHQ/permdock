import { describe, expect, it } from "vitest";

import type { Subject } from "../../src/index.ts";

import { buildCatalog } from "../../src/cli/catalog-doc.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  getPermDock,
  ofClass,
  readable,
  relation,
  resource,
  role,
  transitions,
} from "../../src/index.ts";

describe("transitions and action classes", () => {
  it("generates title and description, preserves from and class, and publishes them in the catalog", () => {
    const permissions = definePermissions({
      rental: resource(
        readable({
          actions: transitions({
            checkOut: { from: ["reserved"], class: "post" },
            cancel: {
              from: ["reserved", "out"],
              class: "void",
              destructive: true,
            },
          }),
        }),
      ),
    });

    expect(permissions.rental.checkOut.meta).toStrictEqual({
      from: ["reserved"],
      class: "post",
      title: "Check out",
      description: "Transition from reserved",
    });
    expect(permissions.rental.cancel.meta).toStrictEqual({
      from: ["reserved", "out"],
      class: "void",
      destructive: true,
      title: "Cancel",
      description: "Transition from reserved, out",
    });

    const catalog = buildCatalog(
      permissions,
      {
        definitionFiles: {},
        roleNames: [],
        planNames: [],
        usages: [],
        warnings: [],
      },
      "2026-12-17T00:00:00.000Z",
    );
    const checkOut = catalog.permissions.find(
      (item) => item.key === "rental.checkOut",
    );
    expect(checkOut?.from).toStrictEqual(["reserved"]);
    expect(checkOut?.class).toBe("post");
  });

  it("selects leaves by class with ofClass and throws when nothing matches", async () => {
    type Rental = {
      readonly id: string;
      readonly tenantId: string;
      readonly preparedBy: string;
    };
    const permissions = definePermissions({
      rental: resource<Rental>({
        actions: {
          read: { readOnly: true },
          ...transitions({
            checkOut: { from: ["reserved"], class: "post" },
            checkIn: { from: ["out"], class: "post" },
            cancel: { from: ["reserved", "out"], class: "void" },
          }),
        },
        relations: {
          tenant: { field: "tenantId", memberOf: "tenant" },
          preparer: { principal: "preparedBy" },
        },
      }),
    });

    expect(
      ofClass(permissions.rental, "post").map((leaf) => leaf.key),
    ).toStrictEqual(["rental.checkOut", "rental.checkIn"]);
    expect(() => ofClass(permissions.rental, "missing")).toThrow(
      "ofClass found no permissions with class 'missing'",
    );

    const policy = definePolicy(permissions, {
      scopes: { tenant: { key: "tenantId" } },
      subject: (subject: Subject) => subject,
      roles: [
        role("planner", [allow(ofClass(permissions.rental, "post"))], {
          on: "tenant",
        }),
      ],
      grants: [
        // Separation of duties on one record: the preparer cannot check out their own rental.
        deny(permissions.rental.checkOut, {
          to: relation(permissions.rental, "preparer"),
        }),
      ],
    });

    const permdock = await getPermDock(policy, {
      principal: {
        id: "u1",
        kind: "user",
        tenant: "t1",
        memberships: [{ scope: "tenant", id: "t1", roles: ["planner"] }],
      },
      context: {},
    });

    expect(
      permdock.can(permissions.rental.checkOut, {
        id: "r1",
        tenantId: "t1",
        preparedBy: "u2",
      }),
    ).toBe(true);
    expect(
      permdock.can(permissions.rental.checkOut, {
        id: "r2",
        tenantId: "t1",
        preparedBy: "u1",
      }),
    ).toBe(false);
    expect(
      permdock.can(permissions.rental.cancel, {
        id: "r1",
        tenantId: "t1",
        preparedBy: "u2",
      }),
    ).toBe(false);
  });

  it("rejects empty from arrays", () => {
    expect(() => transitions({ bad: { from: [] } })).toThrow(
      "requires a non-empty 'from' array",
    );
  });
});
