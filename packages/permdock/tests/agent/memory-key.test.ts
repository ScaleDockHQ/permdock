import { describe, expect, it } from "vitest";

import type { Delegation, Subject } from "../../src/index.ts";

import { agentMemoryKey, createPermDock } from "../../src/agent/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";

type Parts = {
  readonly principal?: string;
  readonly tenant?: string;
  readonly actor?: string;
  readonly kind?: string;
  readonly delegation?: Delegation;
};

function subjectOf(parts: Parts = {}): Subject {
  return {
    principal: {
      id: parts.principal ?? "u1",
      roles: ["member"],
      ...(parts.tenant === undefined ? {} : { tenant: parts.tenant }),
    },
    actor: { id: parts.actor ?? "bot", kind: parts.kind ?? "agent" },
    ...(parts.delegation === undefined ? {} : { delegation: parts.delegation }),
    context: {},
  };
}

const delegation: Delegation = {
  scopes: ["doc:read", "doc:send"],
  authorizationDetails: [{ type: "doc", actions: ["read"], identifier: "d1" }],
  access: ["doc:read", { type: "doc", actions: ["read"] }],
};

describe(agentMemoryKey, () => {
  it("is a versioned digest that is stable for one subject", () => {
    const key = agentMemoryKey(subjectOf({ tenant: "o1", delegation }));
    expect(key).toMatch(/^amk1:sha-256:[\w-]{43}$/u);
    expect(agentMemoryKey(subjectOf({ tenant: "o1", delegation }))).toBe(key);
  });

  it("differs by principal, tenant, actor id, actor kind and delegation", () => {
    const keys = [
      {},
      { principal: "u2" },
      { tenant: "o1" },
      { tenant: "o2" },
      { actor: "other-bot" },
      { kind: "service" },
      { delegation },
      { delegation: { scopes: ["doc:read"] } },
      { delegation: { scopes: [] } },
      { delegation: { access: ["doc:read"] } },
    ].map((parts) => agentMemoryKey(subjectOf(parts)));
    expect(new Set(keys).size).toBe(keys.length);
  });

  it("keeps a person's own memory apart from an agent's", () => {
    const { actor: _actor, ...person } = subjectOf();
    expect(agentMemoryKey(person)).not.toBe(agentMemoryKey(subjectOf()));
  });

  it("reads a delegation as a set: order and repeats do not matter", () => {
    const shuffled: Delegation = {
      access: [{ actions: ["read"], type: "doc" }, "doc:read", "doc:read"],
      authorizationDetails: [
        { identifier: "d1", type: "doc", actions: ["read"] },
      ],
      scopes: ["doc:send", "doc:read", "doc:send"],
    };
    expect(agentMemoryKey(subjectOf({ delegation: shuffled }))).toBe(
      agentMemoryKey(subjectOf({ delegation })),
    );
  });

  it("ignores the delegation chain and everything else on the subject", () => {
    const base = subjectOf({ delegation });
    const chained: Subject = {
      ...base,
      delegation: { ...delegation, chain: [{ sub: "u1" }, { sub: "bot" }] },
      context: { ip: "203.0.113.7" },
      session: "s1",
    };
    expect(agentMemoryKey(chained)).toBe(agentMemoryKey(base));
  });

  it("answers null without a principal", () => {
    expect(agentMemoryKey({ principal: null })).toBeNull();
    expect(agentMemoryKey({ principal: { id: "", roles: [] } })).toBeNull();
  });

  it("keys the subject an agent adapter decides with", async () => {
    const permissions = definePermissions({
      doc: resource({ actions: ["read"] }),
    });
    const policy = definePolicy(permissions, {
      roles: [role("member", [allow(permissions.doc.read)])],
      subject: (user: { readonly id: string }) => ({
        id: user.id,
        roles: ["member"],
      }),
    });
    const agent = createPermDock(policy, {
      subject: (context: { readonly user: string }) => ({ id: context.user }),
      actor: () => ({ id: "bot", kind: "agent" }),
      delegation: () => ({ scopes: [permissions.doc.read.scope] }),
      operations: {},
    });
    const keyFor = async (user: string): Promise<string | null> =>
      agentMemoryKey((await agent.getPermDock({ user })).subject);
    expect(await keyFor("u1")).toBe(await keyFor("u1"));
    expect(await keyFor("u1")).not.toBe(await keyFor("u2"));
    expect(await keyFor("u1")).toBe(
      agentMemoryKey({
        principal: { id: "u1", roles: ["member"] },
        actor: { id: "bot", kind: "agent" },
        delegation: { scopes: [permissions.doc.read.scope] },
      }),
    );
  });
});
