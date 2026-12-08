import { describe, expect, it } from "vitest";

import type { Delegation } from "../../src/index.ts";

import { attenuate, coveredByDelegation } from "../../src/index.ts";

const read = { scope: "post:read", resource: "post", action: "read" };
const update = { scope: "post:update", resource: "post", action: "update" };
const remove = { scope: "post:delete", resource: "post", action: "delete" };
const pay = { scope: "invoice:pay", resource: "invoice", action: "pay" };

describe(attenuate, () => {
  it("keeps the scopes both sides name, in the child's order", () => {
    expect(
      attenuate(
        { scopes: ["post:read", "post:update", "invoice:pay"] },
        { scopes: ["invoice:pay", "post:delete", "post:read", "post:read"] },
      ),
    ).toStrictEqual({ scopes: ["invoice:pay", "post:read"] });
  });

  it("delegates nothing when the two sides share no scope", () => {
    const result = attenuate(
      { scopes: ["post:read"] },
      { scopes: ["post:update"] },
    );
    expect(result).toStrictEqual({ scopes: [] });
    expect(coveredByDelegation(read, result)).toBe("no-delegation");
  });

  it("delegates nothing when either side names no dimension", () => {
    expect(attenuate({}, { scopes: ["post:read"] })).toStrictEqual({
      scopes: [],
    });
    expect(attenuate({ scopes: ["post:read"] }, {})).toStrictEqual({
      scopes: [],
    });
    expect(
      attenuate({ chain: ["u_1"] }, { scopes: ["post:read"], chain: "agent" }),
    ).toStrictEqual({ scopes: [], chain: ["u_1", "agent"] });
  });

  it("delegates nothing for an input that is not a delegation", () => {
    // SAFETY: stands for an unvalidated value from a JavaScript caller.
    const missing = undefined as unknown as Delegation;
    expect(attenuate(missing, { scopes: ["post:read"] })).toStrictEqual({
      scopes: [],
    });
    // SAFETY: as above, `scopes` is a string instead of a list.
    const wrong = { scopes: "post:read" } as unknown as Delegation;
    expect(attenuate({ scopes: ["post:read"] }, wrong)).toStrictEqual({
      scopes: [],
    });
  });

  it("never matches one dimension against another", () => {
    expect(
      attenuate(
        { scopes: ["post:read"] },
        { authorizationDetails: [{ type: "post", actions: ["read"] }] },
      ),
    ).toStrictEqual({ scopes: [] });
  });

  it("narrows authorization details to the shared actions and identifier", () => {
    expect(
      attenuate(
        {
          authorizationDetails: [
            { type: "post", actions: ["read", "update"] },
            { type: "invoice" },
          ],
        },
        {
          authorizationDetails: [
            { type: "post", actions: ["update", "delete"], identifier: "p1" },
            { type: "invoice", actions: ["pay"] },
            { type: "comment" },
          ],
        },
      ),
    ).toStrictEqual({
      authorizationDetails: [
        { type: "post", actions: ["update"], identifier: "p1" },
        { type: "invoice", actions: ["pay"] },
      ],
    });
  });

  it("drops a detail pair with different identifiers, no shared action or another member that differs", () => {
    expect(
      attenuate(
        {
          authorizationDetails: [
            { type: "post", identifier: "p1" },
            { type: "invoice", actions: ["read"] },
            { type: "comment", locations: ["https://a.example"] },
          ],
        },
        {
          authorizationDetails: [
            { type: "post", identifier: "p2" },
            { type: "invoice", actions: ["pay"] },
            { type: "comment", locations: ["https://b.example"] },
          ],
        },
      ),
    ).toStrictEqual({ authorizationDetails: [] });
  });

  it("carries a member only one side of a detail pair has", () => {
    expect(
      attenuate(
        { authorizationDetails: [{ type: "post", locations: ["https://a"] }] },
        { authorizationDetails: [{ type: "post", datatypes: ["title"] }] },
      ),
    ).toStrictEqual({
      authorizationDetails: [
        { type: "post", locations: ["https://a"], datatypes: ["title"] },
      ],
    });
  });

  it("drops a detail whose actions or identifier has the wrong type", () => {
    // SAFETY: the wrong-typed fields stand for an unvalidated token payload.
    const wrong = {
      authorizationDetails: [
        { type: "post", actions: "read" },
        { type: "invoice", identifier: ["i1"] },
      ],
    } as unknown as Delegation;
    expect(
      attenuate(
        { authorizationDetails: [{ type: "post" }, { type: "invoice" }] },
        wrong,
      ),
    ).toStrictEqual({ authorizationDetails: [] });
  });

  it("intersects GNAP access: equal strings, and objects of the same type", () => {
    expect(
      attenuate(
        {
          access: [
            "post:read",
            "post:update",
            { type: "invoice", actions: ["read", "pay"] },
          ],
        },
        {
          access: [
            "post:update",
            "post:delete",
            { type: "invoice", actions: ["pay"], identifier: "i1" },
            { type: "https://api.example/invoice", actions: ["pay"] },
          ],
        },
      ),
    ).toStrictEqual({
      access: [
        "post:update",
        { type: "invoice", actions: ["pay"], identifier: "i1" },
      ],
    });
  });

  it("extends the chain: the parent's entries, then the child's", () => {
    expect(
      attenuate(
        { scopes: ["post:read"], chain: ["u_1", "orchestrator"] },
        { scopes: ["post:read"], chain: "researcher" },
      ),
    ).toStrictEqual({
      scopes: ["post:read"],
      chain: ["u_1", "orchestrator", "researcher"],
    });
    expect(
      attenuate(
        { scopes: ["post:read"], chain: { sub: "orchestrator" } },
        { scopes: ["post:read"] },
      ),
    ).toStrictEqual({
      scopes: ["post:read"],
      chain: [{ sub: "orchestrator" }],
    });
    expect(
      attenuate({ scopes: ["post:read"] }, { scopes: ["post:read"] }),
    ).toStrictEqual({ scopes: ["post:read"] });
  });

  it("leaves its inputs unchanged", () => {
    const parent = Object.freeze({
      scopes: Object.freeze(["post:read"]),
      chain: Object.freeze(["u_1"]),
    });
    const child = Object.freeze({ scopes: Object.freeze(["post:read"]) });
    expect(attenuate(parent, child)).toStrictEqual({
      scopes: ["post:read"],
      chain: ["u_1"],
    });
  });
});

/** A small deterministic generator, so a failure names its seed. */
function generator(seed: number): () => number {
  let state = seed;
  return (): number => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return state / 2 ** 32;
  };
}

const permissionsUnderTest = [read, update, remove, pay];
const scopePool = permissionsUnderTest.map((permission) => permission.scope);
const typePool = ["post", "invoice", "https://api.example/post"];
const actionPool = ["read", "update", "delete", "pay"];
const idPool = ["p1", "p2"];

function subset<T>(next: () => number, pool: readonly T[]): T[] {
  return pool.filter(() => next() < 0.5);
}

function entry(next: () => number): Record<string, unknown> & { type: string } {
  return {
    type: typePool[Math.floor(next() * typePool.length)] ?? "post",
    ...(next() < 0.6 ? { actions: subset(next, actionPool) } : {}),
    ...(next() < 0.3
      ? { identifier: idPool[Math.floor(next() * idPool.length)] }
      : {}),
  };
}

function entries(
  next: () => number,
): (Record<string, unknown> & { type: string })[] {
  return Array.from({ length: Math.floor(next() * 3) }, () => entry(next));
}

function delegation(next: () => number): Delegation {
  return {
    ...(next() < 0.6 ? { scopes: subset(next, scopePool) } : {}),
    ...(next() < 0.5 ? { authorizationDetails: entries(next) } : {}),
    ...(next() < 0.5
      ? { access: [...subset(next, scopePool), ...entries(next)] }
      : {}),
  };
}

const cases = permissionsUnderTest.flatMap((permission) =>
  [undefined, ...idPool].flatMap((id) =>
    [false, true].map((hasActor) => ({ permission, id, hasActor })),
  ),
);

describe("attenuate never widens", () => {
  it("covers a permission only when the parent and the child both cover it", () => {
    for (let seed = 1; seed <= 400; seed += 1) {
      const next = generator(seed);
      const parent = delegation(next);
      const child = delegation(next);
      const result = attenuate(parent, child);
      const covered = cases.filter(
        ({ permission, id, hasActor }) =>
          coveredByDelegation(permission, result, id, hasActor) === undefined,
      );
      for (const { permission, id, hasActor } of covered) {
        const where = `seed ${seed}, ${permission.scope}, id ${String(id)}, actor ${String(hasActor)}`;
        expect(
          coveredByDelegation(permission, parent, id, hasActor),
          `parent: ${where}`,
        ).toBeUndefined();
        expect(
          coveredByDelegation(permission, child, id, hasActor),
          `child: ${where}`,
        ).toBeUndefined();
      }
    }
  });

  it("keeps what both sides state the same way", () => {
    for (let seed = 1; seed <= 100; seed += 1) {
      const same = delegation(generator(seed));
      const result = attenuate(same, same);
      for (const permission of permissionsUnderTest) {
        for (const id of [undefined, ...idPool]) {
          expect(
            coveredByDelegation(permission, result, id, true) === undefined,
            `seed ${seed}, ${permission.scope}, id ${String(id)}`,
          ).toBe(coveredByDelegation(permission, same, id, true) === undefined);
        }
      }
    }
  });
});
