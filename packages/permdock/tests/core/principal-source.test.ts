import { describe, expect, it } from "vitest";

import type {
  PrincipalIdentity,
  PrincipalSource,
} from "../../src/core/principal-source.ts";

import { principalDisplay } from "../../src/core/principal-display.ts";
import {
  loadPrincipal,
  loadPrincipalByIdentity,
  memoryPrincipalSource,
  normalizeIdentity,
} from "../../src/core/principal-source.ts";
import { testPrincipalSource } from "../../src/testing/conformance/principals.ts";

const alice = {
  id: "u_alice",
  kind: "user" as const,
  memberships: [{ scope: "tenant", id: "acme", roles: ["admin"] }],
};
const carol = {
  id: "c_carol",
  kind: "contact" as const,
  memberships: [{ on: { resource: "ticket", id: "t1" }, roles: ["requester"] }],
};

const source = memoryPrincipalSource({
  principals: [alice, carol],
  identities: [
    {
      identity: { kind: "email", value: " Alice@Example.com " },
      principal: "u_alice",
    },
    {
      identity: {
        kind: "chat",
        provider: "slack",
        value: "U123",
        workspace: "T9",
      },
      principal: "u_alice",
    },
    {
      identity: { kind: "email", value: "carol@customer.test" },
      principal: "c_carol",
    },
    {
      identity: { kind: "email", value: "ghost@example.com" },
      principal: "u_ghost",
    },
  ],
  display: { u_alice: { name: "Alice Adams" } },
});

describe("a principal source that throws for one id", () => {
  testPrincipalSource(
    {
      principal: (id) => {
        if (id === "u_down") {
          throw new Error("directory down");
        }
        return source.principal(id);
      },
    },
    { principals: [{ id: "u_down" }, { id: alice.id }] },
  );
});

describe("memoryPrincipalSource conformance", () => {
  testPrincipalSource(source, {
    principals: [
      { id: "u_alice", expect: alice },
      { id: "c_carol", tenant: "acme", expect: carol },
      { id: "nobody", expect: null },
    ],
    identities: [
      {
        identity: { kind: "email", value: "ALICE@example.com" },
        expect: "u_alice",
      },
      {
        identity: {
          kind: "chat",
          provider: "slack",
          value: "U123",
          workspace: "T9",
        },
        expect: "u_alice",
      },
      {
        identity: { kind: "chat", provider: "slack", value: "U123" },
        expect: null,
      },
      {
        identity: {
          kind: "chat",
          provider: "teams",
          value: "U123",
          workspace: "T9",
        },
        expect: null,
      },
      {
        identity: { kind: "email", value: "nobody@example.com" },
        expect: null,
      },
    ],
    display: [
      { id: "u_alice", expect: { name: "Alice Adams" } },
      { id: "c_carol", expect: null },
    ],
  });
});

describe(principalDisplay, () => {
  it("answers an empty map without a source or a display method", async () => {
    expect((await principalDisplay(undefined, ["u_alice"])).size).toBe(0);
    const bare: PrincipalSource = { principal: () => null };
    expect((await principalDisplay(bare, ["u_alice"])).size).toBe(0);
  });

  it("answers an empty map for a source that throws, rejects or answers no Map", async () => {
    const failing: readonly NonNullable<PrincipalSource["display"]>[] = [
      () => {
        throw new Error("directory down");
      },
      () => Promise.reject(new Error("directory down")),
      // SAFETY: a source that breaks the contract, to show the reader ignores it.
      () => ({ u_alice: { name: "Alice" } }) as never,
      // SAFETY: a source that breaks the contract, to show the reader ignores it.
      () => null as never,
    ];
    for (const display of failing) {
      expect((await principalDisplay({ display }, ["u_alice"])).size).toBe(0);
    }
  });

  it("asks once per distinct non-empty id and keeps only asked ids", async () => {
    const asked: string[][] = [];
    const found = await principalDisplay(
      {
        display: (ids) => {
          asked.push([...ids]);
          return new Map([
            ["u_alice", { name: "Alice Adams" }],
            ["u_mallory", { name: "Mallory" }],
          ]);
        },
      },
      ["u_alice", "", "u_alice", "u_bob"],
    );
    expect(asked).toStrictEqual([["u_alice", "u_bob"]]);
    expect([...found]).toStrictEqual([["u_alice", { name: "Alice Adams" }]]);
    expect(Object.isFrozen(found.get("u_alice"))).toBe(true);
  });

  it("asks 100 ids at a time and keeps the batches that answered", async () => {
    const ids = Array.from({ length: 250 }, (_, index) => `u_${index}`);
    const sizes: number[] = [];
    const found = await principalDisplay(
      {
        display: (batch) => {
          sizes.push(batch.length);
          if (batch.includes("u_100")) {
            throw new Error("directory down");
          }
          return new Map(batch.map((id) => [id, { name: `User ${id}` }]));
        },
      },
      ids,
    );
    expect(sizes).toStrictEqual([100, 100, 50]);
    expect(found.size).toBe(150);
    expect(found.has("u_100")).toBe(false);
    expect(found.get("u_249")).toStrictEqual({ name: "User u_249" });
  });

  it("shows a name as one line of at most 120 characters and drops an unusable one", async () => {
    const found = await principalDisplay(
      {
        display: () =>
          new Map<string, { readonly name: string }>([
            ["a", { name: "  Ada\n\tLovelace\u0000\u202E  " }],
            ["b", { name: "x".repeat(300) }],
            ["c", { name: " \n " }],
            // SAFETY: a name that is not a string, to show the reader drops the entry.
            ["d", { name: 7 as never }],
            // SAFETY: an entry that is not an object, to show the reader drops it.
            ["e", "Eve" as never],
          ]),
      },
      ["a", "b", "c", "d", "e"],
    );
    expect(found.get("a")).toStrictEqual({ name: "Ada Lovelace" });
    expect(found.get("b")?.name).toHaveLength(120);
    expect([...found.keys()]).toStrictEqual(["a", "b"]);
  });
});

describe(memoryPrincipalSource, () => {
  it("returns a frozen copy each time", async () => {
    const first = await source.principal("u_alice");
    const second = await source.principal("u_alice");
    expect(first).toStrictEqual(alice);
    expect(first).not.toBe(alice);
    expect(first).not.toBe(second);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first?.memberships)).toBe(true);
    expect(Object.isFrozen(alice)).toBe(false);
  });

  it("links an identity to a principal it does not hold as null", async () => {
    expect(
      await source.principalByIdentity?.({
        kind: "email",
        value: "ghost@example.com",
      }),
    ).toBeNull();
  });

  it("answers display for the listed ids that have an entry", async () => {
    const found = await source.display(["c_carol", "u_alice", "nobody"]);
    expect([...found]).toStrictEqual([["u_alice", { name: "Alice Adams" }]]);
    expect(
      await memoryPrincipalSource({ principals: [alice] }).display(["u_alice"]),
    ).toStrictEqual(new Map());
  });

  it("refuses a display entry for an unknown principal or without a name", () => {
    expect(() =>
      memoryPrincipalSource({
        principals: [alice],
        display: { u_ghost: { name: "Ghost" } },
      }),
    ).toThrow(TypeError);
    expect(() =>
      memoryPrincipalSource({
        principals: [alice],
        display: { u_alice: { name: " " } },
      }),
    ).toThrow(TypeError);
  });

  it("works without identities", async () => {
    const bare = memoryPrincipalSource({ principals: [alice] });
    expect(
      await bare.principalByIdentity?.({ kind: "email", value: "a@b.c" }),
    ).toBeNull();
  });

  it("refuses a principal without an id and a duplicate id", () => {
    expect(() => memoryPrincipalSource({ principals: [{ id: "" }] })).toThrow(
      TypeError,
    );
    expect(() => memoryPrincipalSource({ principals: [alice, alice] })).toThrow(
      TypeError,
    );
  });

  it("refuses an invalid identity link", () => {
    expect(() =>
      memoryPrincipalSource({
        principals: [alice],
        identities: [
          // SAFETY: an invalid kind on purpose, to check the definition-time refusal.
          {
            identity: { kind: "phone", value: "1" } as never,
            principal: "u_alice",
          },
        ],
      }),
    ).toThrow(TypeError);
  });
});

describe(normalizeIdentity, () => {
  it("trims and lower-cases an email and drops provider and workspace", () => {
    expect(
      normalizeIdentity({
        kind: "email",
        value: "  Bob@Example.COM ",
        provider: "x",
        workspace: "y",
      }),
    ).toStrictEqual({ kind: "email", value: "bob@example.com" });
  });

  it("keeps a chat identity as given and needs a provider", () => {
    expect(
      normalizeIdentity({ kind: "chat", provider: "slack", value: "U1" }),
    ).toStrictEqual({ kind: "chat", provider: "slack", value: "U1" });
    expect(normalizeIdentity({ kind: "chat", value: "U1" })).toBeUndefined();
  });

  it("refuses anything that is not an identity", () => {
    for (const value of [
      null,
      "a@b.c",
      [],
      { kind: "email", value: "" },
      { kind: "email", value: "   " },
      { kind: "email" },
      { kind: "sms", value: "1" },
      { kind: "chat", provider: "", value: "U1" },
      { kind: "chat", provider: "slack", value: "U1", workspace: 3 },
      JSON.parse('{"__proto__":{"kind":"email","value":"a@b.c"}}'),
    ]) {
      expect(normalizeIdentity(value)).toBeUndefined();
    }
  });

  it("reads only own properties", () => {
    const inherited = Object.create({ kind: "email", value: "a@b.c" });
    expect(normalizeIdentity(inherited)).toBeUndefined();
  });
});

describe(loadPrincipal, () => {
  const throwing: PrincipalSource = {
    principal() {
      throw new Error("db down");
    },
    principalByIdentity() {
      throw new Error("db down");
    },
  };
  const rejecting: PrincipalSource = {
    principal: () => Promise.reject(new Error("db down")),
    principalByIdentity: () => Promise.reject(new Error("db down")),
  };

  it("passes the tenant and returns the principal", async () => {
    const seen: unknown[] = [];
    const recording: PrincipalSource = {
      principal(id, options) {
        seen.push(options);
        return { id };
      },
    };
    expect(await loadPrincipal(recording, "u_1", "acme")).toStrictEqual({
      id: "u_1",
    });
    expect(await loadPrincipal(recording, "u_1")).toStrictEqual({ id: "u_1" });
    expect(seen).toStrictEqual([{ tenant: "acme" }, {}]);
  });

  it("is null for a missing source, a throw, a rejection or a wrong id", async () => {
    expect(await loadPrincipal(undefined, "u_1")).toBeNull();
    expect(await loadPrincipal(throwing, "u_1")).toBeNull();
    expect(await loadPrincipal(rejecting, "u_1")).toBeNull();
    expect(
      await loadPrincipal({ principal: () => ({ id: "u_2" }) }, "u_1"),
    ).toBeNull();
    expect(
      // SAFETY: a source that breaks its contract on purpose.
      await loadPrincipal({ principal: () => "u_1" as never }, "u_1"),
    ).toBeNull();
    expect(
      // SAFETY: a source that breaks its contract on purpose.
      await loadPrincipal({ principal: () => undefined as never }, "u_1"),
    ).toBeNull();
    expect(await loadPrincipal(source, "")).toBeNull();
  });

  it("is null for an identity lookup that cannot answer", async () => {
    const email: PrincipalIdentity = { kind: "email", value: "a@b.c" };
    expect(await loadPrincipalByIdentity(undefined, email)).toBeNull();
    expect(
      await loadPrincipalByIdentity({ principal: () => null }, email),
    ).toBeNull();
    expect(await loadPrincipalByIdentity(throwing, email)).toBeNull();
    expect(await loadPrincipalByIdentity(rejecting, email)).toBeNull();
    expect(
      await loadPrincipalByIdentity(source, { kind: "chat", value: "U1" }),
    ).toBeNull();
    expect(
      await loadPrincipalByIdentity(
        // SAFETY: a source that breaks its contract on purpose.
        {
          principal: () => null,
          principalByIdentity: () => ({ id: 3 }) as never,
        },
        email,
      ),
    ).toBeNull();
  });

  it("normalises an email before the lookup", async () => {
    const seen: PrincipalIdentity[] = [];
    const recording: PrincipalSource = {
      principal: () => null,
      principalByIdentity(identity) {
        seen.push(identity);
        return { id: "u_1" };
      },
    };
    expect(
      await loadPrincipalByIdentity(recording, {
        kind: "email",
        value: " A@B.C ",
      }),
    ).toStrictEqual({ id: "u_1" });
    expect(seen).toStrictEqual([{ kind: "email", value: "a@b.c" }]);
  });
});
