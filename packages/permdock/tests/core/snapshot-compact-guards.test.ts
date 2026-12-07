import { describe, expect, it } from "vitest";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { expandSnapshot } from "../../src/core/snapshot-compact.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";

const base = {
  v: 3,
  issuedAt: "1970-01-01T00:00:00Z",
  subject: { principal: null, context: {} },
  roles: [],
  tenants: [],
  heads: [{ effect: "allow", role: null, to: { kind: "authenticated" } }],
  conditions: [0],
  grants: [["post.read", 0]],
};

describe("compact snapshot guards", () => {
  it("expands a valid document", () => {
    const snapshot = expandSnapshot(parseSnapshot(JSON.stringify(base)));
    expect(snapshot.grants[0]).toStrictEqual({
      permission: "post.read",
      effect: "allow",
      role: null,
      to: { kind: "authenticated" },
    });
  });

  it.each([
    ["an index past the table", ["post.read", 1]],
    ["a negative index", ["post.read", -1]],
    ["a fractional index", ["post.read", 0.5]],
    ["a string index", ["post.read", "0"]],
    ["a missing index", ["post.read"]],
    ["a missing permission", [0]],
    ["an object grant", { permission: "post.read", cond: 0 }],
    ["an empty list", ["post.read", []]],
    ["a bad index in a list", ["post.read", [0, 4]]],
  ])("throws on %s", (_name, grant) => {
    expect(() =>
      parseSnapshot(JSON.stringify({ ...base, grants: [grant] })),
    ).toThrow(/PermDock: snapshot/u);
  });

  it.each([
    ["a head index past the table", [1]],
    ["a terms object without a head", [{ effect: "allow" }]],
    ["a rest that is not an object", [[0, 1]]],
    ["a longer tuple", [[0, {}, {}]]],
  ])("throws on a condition with %s", (_name, conditions) => {
    expect(() =>
      parseSnapshot(JSON.stringify({ ...base, conditions })),
    ).toThrow(/PermDock: snapshot conditions/u);
  });

  it("expands a list of indexes in order", () => {
    const snapshot = parseSnapshot(
      JSON.stringify({
        ...base,
        heads: [
          ...base.heads,
          { effect: "deny", role: null, to: { kind: "authenticated" } },
        ],
        conditions: [0, 1],
        grants: [["post.read", [0, 1, 0]]],
      }),
    );
    expect(
      expandSnapshot(snapshot).grants.map((grant) => grant.effect),
    ).toStrictEqual(["allow", "deny", "allow"]);
  });

  it("puts a head and its rest back in the order the terms were written", () => {
    const snapshot = parseSnapshot(
      JSON.stringify({
        ...base,
        heads: [{ ...base.heads[0], scope: "tenant" }],
        conditions: [[0, { where: { op: "eq", field: "a", value: 1 } }]],
      }),
    );
    expect(JSON.stringify(expandSnapshot(snapshot).grants[0])).toBe(
      JSON.stringify({
        permission: "post.read",
        effect: "allow",
        role: null,
        to: { kind: "authenticated" },
        where: { op: "eq", field: "a", value: 1 },
        scope: "tenant",
      }),
    );
  });

  it("throws when conditions or heads is not an array", () => {
    expect(() =>
      parseSnapshot(JSON.stringify({ ...base, conditions: {} })),
    ).toThrow(/conditions/u);
    expect(() => parseSnapshot(JSON.stringify({ ...base, heads: {} }))).toThrow(
      /heads/u,
    );
  });

  it("refuses a version 2 document and names the fix", () => {
    expect(() => parseSnapshot(JSON.stringify({ ...base, v: 2 }))).toThrow(
      /snapshot version 2 is no longer read; this permdock reads version 3/u,
    );
  });

  it("throws on an unknown version", () => {
    expect(() => parseSnapshot(JSON.stringify({ ...base, v: 4 }))).toThrow(
      /unsupported snapshot version/u,
    );
  });

  it("rejects a prototype key inside a condition", () => {
    const text = JSON.stringify(base).replace(
      '"role":null',
      '"role":null,"where":{"__proto__":{"eq":1}}',
    );
    expect(() => parseSnapshot(text)).toThrow(/snapshot/iu);
  });

  it("denies everything through an instance of a bad document's empty twin", () => {
    const empty = parseSnapshot(JSON.stringify({ ...base, grants: [] }));
    expect(fromSnapshot(empty).grantedPermissions()).toStrictEqual([]);
  });
});

describe("compact snapshot assignable", () => {
  const leaf = (key: string) => ({ key });
  const withAssignable = (
    permissions: readonly unknown[],
    table: readonly unknown[] = [
      leaf("doc.read"),
      leaf("doc.update"),
      leaf("doc.delete"),
    ],
  ) => ({
    ...base,
    tenants: ["t1"],
    permissions: table,
    assignable: [{ tenant: "t1", roles: [], permissions }],
  });

  it("expands a range and derives the fields the key holds", () => {
    const snapshot = expandSnapshot(
      parseSnapshot(JSON.stringify(withAssignable([[0, 2]]))),
    );
    expect(snapshot.assignable?.[0]?.permissions).toStrictEqual([
      {
        key: "doc.read",
        scope: "doc:read",
        resource: "doc",
        action: "read",
        meta: {},
        kind: "instance",
      },
      {
        key: "doc.update",
        scope: "doc:update",
        resource: "doc",
        action: "update",
        meta: {},
        kind: "instance",
      },
      {
        key: "doc.delete",
        scope: "doc:delete",
        resource: "doc",
        action: "delete",
        meta: {},
        kind: "instance",
      },
    ]);
  });

  it.each([
    ["a reversed range", [[2, 0]]],
    ["a range past the table", [[1, 3]]],
    ["a range with three items", [[0, 1, 2]]],
  ])("throws on %s", (_name, permissions) => {
    expect(() =>
      parseSnapshot(JSON.stringify(withAssignable(permissions))),
    ).toThrow(/PermDock: snapshot assignable/u);
  });

  it("throws on a permission with no key or no derivable resource", () => {
    expect(() =>
      parseSnapshot(JSON.stringify(withAssignable([0], [{}]))),
    ).toThrow(/PermDock: snapshot permissions/u);
    expect(() =>
      parseSnapshot(JSON.stringify(withAssignable([0], [leaf("plain")]))),
    ).toThrow(/needs a resource and an action/u);
  });
});
