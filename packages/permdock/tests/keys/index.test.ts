import { describe, expect, it } from "vitest";

import type { GrantedKeySets } from "../../src/keys/index.ts";

import { grantedKeysFor, isGrantedKeySets } from "../../src/keys/index.ts";

const sets: GrantedKeySets = {
  sets: [["profile.update"], ["profile.update", "quote.read"]],
  tenants: { T: 1, B: 1, P: 0 },
  noTenant: 0,
};

const quoteRead = { key: "quote.read" };

describe(grantedKeysFor, () => {
  it("reads one tenant's keys and answers by handle", () => {
    const granted = grantedKeysFor(sets, "T");
    expect(granted.keys).toStrictEqual(["profile.update", "quote.read"]);
    expect(granted.has(quoteRead)).toBe(true);
    expect(granted.has({ key: "quote.update" })).toBe(false);
  });

  it("reads the keys held without a tenant for null, undefined and empty", () => {
    for (const tenant of [null, undefined, ""]) {
      expect(grantedKeysFor(sets, tenant).keys).toStrictEqual([
        "profile.update",
      ]);
    }
  });

  it("grants nothing in a tenant the sets do not list", () => {
    expect(grantedKeysFor(sets, "X").has(quoteRead)).toBe(false);
    expect(grantedKeysFor(sets, "__proto__").keys).toStrictEqual([]);
    expect(grantedKeysFor(sets, "toString").keys).toStrictEqual([]);
  });

  it("grants nothing for a value that is not a GrantedKeySets", () => {
    // SAFETY: the point of the test is input the type does not allow.
    const broken = { sets: [[1]], tenants: { T: 0 }, noTenant: 0 } as never;
    expect(grantedKeysFor(broken, "T").has(quoteRead)).toBe(false);
  });

  it("answers false for something that is not a permission", () => {
    // SAFETY: a caller holding untyped data.
    expect(grantedKeysFor(sets, "T").has(null as never)).toBe(false);
  });
});

describe(isGrantedKeySets, () => {
  it("accepts the shape grantedKeySets builds, after a JSON round trip", () => {
    expect(isGrantedKeySets(JSON.parse(JSON.stringify(sets)))).toBe(true);
  });

  it("refuses an index out of range and a non-integer index", () => {
    expect(isGrantedKeySets({ ...sets, noTenant: 2 })).toBe(false);
    expect(isGrantedKeySets({ ...sets, tenants: { T: 0.5 } })).toBe(false);
    expect(isGrantedKeySets({ ...sets, tenants: [] })).toBe(false);
    expect(isGrantedKeySets(null)).toBe(false);
  });
});
