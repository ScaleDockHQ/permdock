import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { AgentRecord, AgentSource } from "../../src/agent/index.ts";
import type { Delegation, Subject } from "../../src/index.ts";

import { createPermDock, memoryAgentSource } from "../../src/agent/index.ts";
import { definePermDock } from "../../src/app/index.ts";
import {
  actor,
  allow,
  defineOperations,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { testAgentSource } from "../../src/testing/conformance/agents.ts";

const Doc = z.object({ id: z.string() });
const Model = z.object({ id: z.string() });

const permissions = definePermissions({
  doc: resource(Doc, { id: "id", actions: ["read", "send"] }),
  model: resource(Model, { id: "id", actions: ["use"] }),
});

type User = { readonly id: string; readonly roles: readonly string[] };

const policy = definePolicy(permissions, {
  roles: [
    role("member", [
      allow(permissions.doc.read),
      allow(permissions.doc.send),
      allow(permissions.model.use),
    ]),
  ],
  subject: (user: User | null) => user,
});

const operations = defineOperations(permissions, {
  read_doc: {
    permission: permissions.doc.read,
    data: (input: { readonly id: string }) => ({ id: input.id }),
    results: permissions.doc.read,
  },
  send_doc: {
    permission: permissions.doc.send,
    data: (input: { readonly id: string }) => ({ id: input.id }),
  },
});

const models = {
  "small-model": permissions.model.use,
  "large-model": permissions.model.use,
};

type Context = {
  readonly user: User | Subject;
  readonly agent?: string;
  readonly delegation?: Delegation;
  readonly tenant?: string;
};

const user: User = { id: "u1", roles: ["member"] };

const everything: Delegation = {
  scopes: [
    permissions.doc.read.scope,
    permissions.doc.send.scope,
    permissions.model.use.scope,
  ],
};
const readOnly: Delegation = { scopes: [permissions.doc.read.scope] };

function agentWith(agents?: AgentSource) {
  return createPermDock(policy, {
    subject: (context: Context) => context.user,
    actor: (context: Context) =>
      context.agent === undefined
        ? undefined
        : { id: context.agent, kind: "agent", tools: Object.keys(operations) },
    delegation: (context: Context) => context.delegation,
    tenant: (context: Context) => context.tenant,
    operations,
    models,
    ...(agents === undefined ? {} : { agents }),
  });
}

type Agent = ReturnType<typeof agentWith>;

async function reasonOf(
  agent: Agent,
  name: string,
  context: Context,
): Promise<string> {
  const verdict = await agent.decideOperation(name, { id: "d1" }, context);
  return verdict.outcome === "denied"
    ? `denied:${verdict.decision?.denials[0]?.reason}`
    : verdict.outcome;
}

function record(extra: Partial<AgentRecord> = {}): AgentRecord {
  return { id: "bot", owner: "u1", status: "active", ...extra };
}

function sourceOf(...agents: readonly AgentRecord[]): AgentSource {
  return memoryAgentSource({ agents });
}

const run: Context = { user, agent: "bot", delegation: everything };

describe("agent adapters: the agents option", () => {
  it("leaves an agent actor as it is without the option", async () => {
    const agent = agentWith();
    expect(await reasonOf(agent, "send_doc", run)).toBe("granted");
  });

  it("runs an active agent of the principal under the run's delegation", async () => {
    const agent = agentWith(sourceOf(record()));
    expect(await reasonOf(agent, "send_doc", run)).toBe("granted");
    expect(
      await reasonOf(agent, "send_doc", { ...run, delegation: readOnly }),
    ).toBe("denied:not-delegated");
  });

  it("denies every decision of an unknown agent", async () => {
    const agent = agentWith(sourceOf(record({ id: "other" })));
    expect(await reasonOf(agent, "read_doc", run)).toBe("denied:no-delegation");
    expect(await reasonOf(agent, "send_doc", run)).toBe("denied:no-delegation");
    expect((await agent.decideModel("small-model", run)).outcome).toBe(
      "denied",
    );
    expect(await agent.permittedModels(run)).toStrictEqual([]);
    expect([...(await agent.allowedOperations(run))]).toStrictEqual([]);
    expect(
      await agent.filterResults("read_doc", [{ id: "d1" }], run),
    ).toStrictEqual([]);
  });

  it("denies every decision of a suspended agent", async () => {
    const agent = agentWith(sourceOf(record({ status: "suspended" })));
    expect(await reasonOf(agent, "read_doc", run)).toBe("denied:no-delegation");
    expect((await agent.decideModel("small-model", run)).outcome).toBe(
      "denied",
    );
    expect([...(await agent.allowedOperations(run))]).toStrictEqual([]);
  });

  it("reads the source on every call under the cache option, so a suspension is not cached", async () => {
    let status: AgentRecord["status"] = "active";
    let reads = 0;
    const agent = createPermDock(
      definePermDock(policy, { cache: { maxStaleMs: 60_000 } }),
      {
        subject: (context: Context) => context.user,
        actor: (context: Context) =>
          context.agent === undefined
            ? undefined
            : {
                id: context.agent,
                kind: "agent",
                tools: Object.keys(operations),
              },
        delegation: (context: Context) => context.delegation,
        operations,
        agents: {
          agent: (id) => {
            reads += 1;
            return record({ id, status });
          },
        },
      },
    );
    expect(await reasonOf(agent, "send_doc", { ...run })).toBe("granted");
    expect(await reasonOf(agent, "send_doc", { ...run })).toBe("granted");
    status = "suspended";
    expect(await reasonOf(agent, "send_doc", { ...run })).toBe(
      "denied:no-delegation",
    );
    status = "active";
    expect(await reasonOf(agent, "send_doc", { ...run })).toBe("granted");
    expect(reads).toBe(4);
  });

  it("denies an agent another principal owns", async () => {
    const agent = agentWith(sourceOf(record({ owner: "u2" })));
    expect(await reasonOf(agent, "read_doc", run)).toBe("denied:no-delegation");
    expect(await agent.permittedModels(run)).toStrictEqual([]);
    const owner: User = { id: "u2", roles: ["member"] };
    expect(await reasonOf(agent, "read_doc", { ...run, user: owner })).toBe(
      "granted",
    );
  });

  it("reads the agent on every call, so a suspension applies at once", async () => {
    let status: AgentRecord["status"] = "active";
    const agent = agentWith({ agent: (id) => record({ id, status }) });
    expect(await reasonOf(agent, "read_doc", run)).toBe("granted");
    status = "suspended";
    expect(await reasonOf(agent, "read_doc", run)).toBe("denied:no-delegation");
  });

  it("gives a run without a delegation the record's template", async () => {
    const agent = agentWith(sourceOf(record({ delegation: readOnly })));
    const bare: Context = { user, agent: "bot" };
    expect(await reasonOf(agent, "read_doc", bare)).toBe("granted");
    expect(await reasonOf(agent, "send_doc", bare)).toBe(
      "denied:not-delegated",
    );
  });

  it("cuts a run's delegation down to the template, never up", async () => {
    const narrowTemplate = agentWith(
      sourceOf(record({ delegation: readOnly })),
    );
    expect(await reasonOf(narrowTemplate, "read_doc", run)).toBe("granted");
    expect(await reasonOf(narrowTemplate, "send_doc", run)).toBe(
      "denied:not-delegated",
    );
    const wideTemplate = agentWith(
      sourceOf(record({ delegation: everything })),
    );
    const narrowRun: Context = { ...run, delegation: readOnly };
    expect(await reasonOf(wideTemplate, "read_doc", narrowRun)).toBe("granted");
    expect(await reasonOf(wideTemplate, "send_doc", narrowRun)).toBe(
      "denied:not-delegated",
    );
  });

  it("denies when the template and the run name different dimensions", async () => {
    const agent = agentWith(sourceOf(record({ delegation: readOnly })));
    const details: Context = {
      ...run,
      delegation: { authorizationDetails: [{ type: "doc" }] },
    };
    expect(await reasonOf(agent, "read_doc", details)).toBe(
      "denied:no-delegation",
    );
  });

  it("restricts the model gate to the record's models", async () => {
    const agent = agentWith(sourceOf(record({ models: ["small-model"] })));
    expect((await agent.decideModel("small-model", run)).outcome).toBe(
      "granted",
    );
    const large = await agent.decideModel("large-model", run);
    expect(large.outcome === "denied" && large.denials[0]?.reason).toBe(
      "not-delegated",
    );
    expect(await agent.permittedModels(run)).toStrictEqual(["small-model"]);
    const open = agentWith(sourceOf(record()));
    expect(await open.permittedModels(run)).toStrictEqual([
      "small-model",
      "large-model",
    ]);
  });

  it("denies when the source throws, and reports the error", async () => {
    const failure = new Error("agents unavailable");
    const agent = agentWith({
      agent: () => {
        throw failure;
      },
    });
    expect(await reasonOf(agent, "read_doc", run)).toBe("denied:no-delegation");
    const errors: unknown[] = [];
    const permdock = await agent.getPermDock(run);
    permdock.on("error", (error: unknown) => {
      errors.push(error);
    });
    expect(errors).toContain(failure);
  });

  it("denies a record with another id or a malformed one", async () => {
    const answers: unknown[] = [
      record({ id: "someone-else" }),
      { id: "bot", owner: "u1" },
      { id: "bot", owner: "u1", status: "paused" },
      { id: "bot", owner: "", status: "active" },
      { id: "bot", owner: "u1", status: "active", delegation: "all" },
      { id: "bot", owner: "u1", status: "active", models: "small-model" },
      "bot",
      undefined,
    ];
    for (const answer of answers) {
      // SAFETY: deliberately not an AgentRecord to prove the adapter fails closed.
      const agent = agentWith({ agent: () => answer as never });
      expect(await reasonOf(agent, "read_doc", run)).toBe(
        "denied:no-delegation",
      );
    }
  });

  it("checks the agent of a full Subject too", async () => {
    const subject: Subject = {
      principal: { id: "u1", roles: ["member"] },
      actor: { id: "bot", kind: "agent", tools: Object.keys(operations) },
      delegation: everything,
      context: {},
    };
    const suspended = agentWith(sourceOf(record({ status: "suspended" })));
    expect(await reasonOf(suspended, "read_doc", { user: subject })).toBe(
      "denied:no-delegation",
    );
    const templated = agentWith(sourceOf(record({ delegation: readOnly })));
    expect(await reasonOf(templated, "read_doc", { user: subject })).toBe(
      "granted",
    );
    expect(await reasonOf(templated, "send_doc", { user: subject })).toBe(
      "denied:not-delegated",
    );
  });

  it("denies a suspended agent a policy delegation would cover", async () => {
    const delegating = definePolicy(permissions, {
      roles: [role("member", [allow(permissions.doc.read)])],
      delegations: [
        {
          from: "member",
          to: actor("agent"),
          permissions: [permissions.doc.read],
        },
      ],
      subject: (given: User | null) => given,
    });
    const build = (status: AgentRecord["status"]) =>
      createPermDock(delegating, {
        subject: () => user,
        actor: () => ({ id: "bot", kind: "agent", tools: ["read_doc"] }),
        operations: { read_doc: operations.read_doc },
        agents: sourceOf(record({ status })),
      });
    const active = await build("active").decideOperation(
      "read_doc",
      { id: "d1" },
      {},
    );
    expect(active.outcome).toBe("granted");
    const suspended = await build("suspended").decideOperation(
      "read_doc",
      { id: "d1" },
      {},
    );
    expect(
      suspended.outcome === "denied" && suspended.decision?.denials[0]?.reason,
    ).toBe("no-delegation");
  });

  it("looks up an actor of any kind", async () => {
    const asked: string[] = [];
    const withKind = (kind: string, agents: AgentSource): Agent =>
      createPermDock(policy, {
        subject: (context: Context) => context.user,
        actor: () => ({ id: "bot", kind }),
        delegation: () => everything,
        operations,
        models,
        agents,
      });
    for (const kind of ["ai-sdk", "openai-agent", "eve", "client"]) {
      const unknown = withKind(kind, {
        agent: (id) => {
          asked.push(id);
          return null;
        },
      });
      expect(await reasonOf(unknown, "read_doc", { user })).toBe(
        "denied:no-delegation",
      );
      expect(
        await reasonOf(withKind(kind, sourceOf(record())), "read_doc", {
          user,
        }),
      ).toBe("granted");
    }
    expect(asked).toStrictEqual(["bot", "bot", "bot", "bot"]);
  });

  it("looks nothing up for a run without an actor", async () => {
    const asked: string[] = [];
    const agent = agentWith({
      agent: (id) => {
        asked.push(id);
        return null;
      },
    });
    expect(await reasonOf(agent, "read_doc", { user })).toBe("granted");
    expect(asked).toStrictEqual([]);
  });

  it("passes the adapter's tenant to the source", async () => {
    const asked: unknown[] = [];
    const agent = agentWith({
      agent: (id, options) => {
        asked.push([id, options]);
        return record({ id });
      },
    });
    await agent.decideOperation("read_doc", { id: "d1" }, run);
    await agent.decideOperation(
      "read_doc",
      { id: "d1" },
      { ...run, tenant: "o1" },
    );
    expect(asked).toStrictEqual([
      ["bot", {}],
      ["bot", { tenant: "o1" }],
    ]);
  });
});

describe(memoryAgentSource, () => {
  const template: Delegation = { scopes: ["doc:read"] };
  testAgentSource(
    sourceOf(
      record({ delegation: template, models: ["small-model"] }),
      record({ id: "old-bot", status: "suspended" }),
      record({ id: "retired-bot", status: "archived", principals: ["u2"] }),
    ),
    {
      agents: [
        {
          id: "bot",
          expect: record({ delegation: template, models: ["small-model"] }),
        },
        {
          id: "old-bot",
          expect: record({ id: "old-bot", status: "suspended" }),
        },
        {
          id: "retired-bot",
          expect: record({
            id: "retired-bot",
            status: "archived",
            principals: ["u2"],
          }),
        },
        { id: "missing", expect: null },
      ],
    },
  );

  it("answers a copy, so a caller cannot change the stored agent", async () => {
    const source = sourceOf(record({ models: ["small-model"] }));
    const first = await source.agent("bot");
    expect(Object.isFrozen(first)).toBe(true);
    expect(await source.agent("bot")).not.toBe(first);
  });

  it("refuses a duplicate id and a malformed agent", () => {
    expect(() => sourceOf(record(), record())).toThrow(/unique id/u);
    expect(() => sourceOf(record({ id: "" }))).toThrow(/unique id/u);
    expect(() =>
      // SAFETY: deliberately an unknown status to prove the source refuses it.
      sourceOf(record({ status: "paused" as never })),
    ).toThrow(/status/u);
  });
});
