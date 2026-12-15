import { describe, expect, it } from "vitest";
import { z } from "zod";

import type {
  AgentRecord,
  AgentRun,
  AgentSource,
} from "../../src/agent/index.ts";
import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { Delegation } from "../../src/index.ts";

import {
  createPermDock,
  mayRunAgent,
  memoryAgentSource,
} from "../../src/agent/index.ts";
import {
  allow,
  defineOperations,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";

const Invoice = z.object({ id: z.string() });

const permissions = definePermissions({
  invoice: resource(Invoice, { id: "id", actions: ["read", "send"] }),
});

type User = { readonly id: string; readonly roles: readonly string[] };

const users: Readonly<Record<string, User>> = {
  clerk: { id: "clerk", roles: ["clerk"] },
  controller: { id: "controller", roles: ["controller"] },
  outsider: { id: "outsider", roles: ["controller"] },
};

const policy = definePolicy(permissions, {
  roles: [
    role("clerk", [allow(permissions.invoice.read)]),
    role("controller", [
      allow(permissions.invoice.read),
      allow(permissions.invoice.send),
    ]),
  ],
  subject: (user: User | null) => user,
});

const operations = defineOperations(permissions, {
  read_invoice: {
    permission: permissions.invoice.read,
    data: (input: { readonly id: string }) => ({ id: input.id }),
  },
  send_invoice: {
    permission: permissions.invoice.send,
    data: (input: { readonly id: string }) => ({ id: input.id }),
  },
});

const toolNames = Object.keys(operations);

const template: Delegation = {
  scopes: [permissions.invoice.read.scope, permissions.invoice.send.scope],
};

type Context = {
  /** The signed-in or responding user the app verified. */
  readonly user: string;
  readonly run?: AgentRun;
};

function agentRecord(extra: Partial<AgentRecord> = {}): AgentRecord {
  return {
    id: "billing-agent",
    owner: "clerk",
    principals: ["controller"],
    status: "active",
    delegation: template,
    ...extra,
  };
}

function agentWith(
  options: {
    readonly agents?: AgentSource;
    readonly run?: (context: Context) => AgentRun | undefined;
    readonly events?: DecisionEvent[];
  } = {},
) {
  return createPermDock(policy, {
    subject: (context: Context) => users[context.user] ?? null,
    actor: () => ({ id: "billing-agent", kind: "agent", tools: toolNames }),
    delegation: () => template,
    run: options.run ?? ((context: Context) => context.run),
    operations,
    ...(options.agents === undefined ? {} : { agents: options.agents }),
    ...(options.events === undefined
      ? {}
      : {
          sink: {
            write: (written) => {
              for (const event of written) {
                if (event.type === "decision") {
                  options.events?.push(event);
                }
              }
            },
          },
        }),
  });
}

async function outcomeOf(
  agent: ReturnType<typeof agentWith>,
  name: string,
  context: Context,
): Promise<string> {
  const verdict = await agent.decideOperation(name, { id: "inv-1" }, context);
  return verdict.outcome === "denied"
    ? `denied:${verdict.decision?.denials[0]?.reason}`
    : verdict.outcome;
}

describe("agent adapters: the run option", () => {
  const started: Context = { user: "clerk", run: { requestedBy: "clerk" } };
  const continued: Context = {
    user: "controller",
    run: { requestedBy: "clerk", continuedBy: "controller" },
  };

  it("bounds a run by the requester's grants, whatever the template allows", async () => {
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
    });
    expect(await outcomeOf(agent, "read_invoice", started)).toBe("granted");
    expect(await outcomeOf(agent, "send_invoice", started)).toBe(
      "denied:no-grant",
    );
  });

  it("continues under the responder's grants, still met with the template", async () => {
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
    });
    expect(await outcomeOf(agent, "send_invoice", continued)).toBe("granted");
    const narrow = agentWith({
      agents: memoryAgentSource({
        agents: [
          agentRecord({
            delegation: { scopes: [permissions.invoice.read.scope] },
          }),
        ],
      }),
    });
    expect(await outcomeOf(narrow, "send_invoice", continued)).toBe(
      "denied:not-delegated",
    );
  });

  it("records the requester and the responder on every decision event", async () => {
    const events: DecisionEvent[] = [];
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
      events,
    });
    await agent.decideOperation("send_invoice", { id: "inv-1" }, started);
    await agent.decideOperation("send_invoice", { id: "inv-1" }, continued);
    expect(
      events.map((event) => [
        event.outcome,
        event.subject.principal?.id,
        event.subject.actor,
      ]),
    ).toStrictEqual([
      [
        "denied",
        "clerk",
        { id: "billing-agent", kind: "agent", run: { requestedBy: "clerk" } },
      ],
      [
        "granted",
        "controller",
        {
          id: "billing-agent",
          kind: "agent",
          run: { requestedBy: "clerk", continuedBy: "controller" },
        },
      ],
    ]);
  });

  it("denies a subject that is not the run's current principal", async () => {
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
    });
    // The requester signs in again after a controller took the run over.
    expect(
      await outcomeOf(agent, "read_invoice", { ...continued, user: "clerk" }),
    ).toBe("denied:no-delegation");
    // A controller presents a run nobody handed over.
    expect(
      await outcomeOf(agent, "send_invoice", {
        ...started,
        user: "controller",
      }),
    ).toBe("denied:no-delegation");
  });

  it("denies a responder or a requester outside the agent's access list", async () => {
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
    });
    expect(
      await outcomeOf(agent, "send_invoice", {
        user: "outsider",
        run: { requestedBy: "clerk", continuedBy: "outsider" },
      }),
    ).toBe("denied:no-delegation");
    expect(
      await outcomeOf(agent, "read_invoice", {
        user: "controller",
        run: { requestedBy: "outsider", continuedBy: "controller" },
      }),
    ).toBe("denied:no-delegation");
  });

  it("checks the run against the principal without an agent source too", async () => {
    const events: DecisionEvent[] = [];
    const agent = agentWith({ events });
    expect(await outcomeOf(agent, "send_invoice", continued)).toBe("granted");
    expect(
      await outcomeOf(agent, "read_invoice", { ...continued, user: "clerk" }),
    ).toBe("denied:no-delegation");
    expect(events[0]?.subject.actor?.run).toStrictEqual(continued.run);
  });

  it("denies every decision when the run is malformed or the option throws", async () => {
    const answers: unknown[] = [
      { requestedBy: "" },
      { requestedBy: "clerk", continuedBy: 7 },
      { continuedBy: "clerk" },
      "clerk",
      null,
    ];
    for (const answer of answers) {
      // SAFETY: deliberately not an AgentRun to prove the adapter fails closed.
      const agent = agentWith({ run: () => answer as never });
      expect(await outcomeOf(agent, "read_invoice", { user: "clerk" })).toBe(
        "denied:no-delegation",
      );
    }
    const throwing = agentWith({
      run: () => {
        throw new Error("run state unavailable");
      },
    });
    expect(await outcomeOf(throwing, "read_invoice", { user: "clerk" })).toBe(
      "denied:no-delegation",
    );
  });

  it("decides a context without a run as before", async () => {
    const events: DecisionEvent[] = [];
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
      events,
    });
    expect(await outcomeOf(agent, "read_invoice", { user: "clerk" })).toBe(
      "granted",
    );
    expect(events[0]?.subject.actor).toStrictEqual({
      id: "billing-agent",
      kind: "agent",
    });
  });

  it("never records a run the actor brought itself", async () => {
    const events: DecisionEvent[] = [];
    const agent = createPermDock(policy, {
      subject: () => users["clerk"] ?? null,
      actor: () => ({
        id: "billing-agent",
        kind: "agent",
        tools: toolNames,
        run: { requestedBy: "someone-else" },
      }),
      delegation: () => template,
      run: () => ({ requestedBy: "clerk" }),
      operations,
      sink: {
        write: (written) => {
          for (const event of written) {
            if (event.type === "decision") {
              events.push(event);
            }
          }
        },
      },
    });
    await agent.decideOperation("read_invoice", { id: "inv-1" }, {});
    expect(events[0]?.subject.actor?.run).toStrictEqual({
      requestedBy: "clerk",
    });
  });
});

describe("agent adapters: archived agents and the access list", () => {
  it("denies every decision of an archived agent", async () => {
    const agent = agentWith({
      agents: memoryAgentSource({
        agents: [agentRecord({ status: "archived" })],
      }),
    });
    for (const context of [
      { user: "clerk", run: { requestedBy: "clerk" } },
      {
        user: "controller",
        run: { requestedBy: "clerk", continuedBy: "controller" },
      },
      { user: "clerk" },
    ]) {
      expect(await outcomeOf(agent, "read_invoice", context)).toBe(
        "denied:no-delegation",
      );
    }
  });

  it("lets a principal on the access list start a run", async () => {
    const agent = agentWith({
      agents: memoryAgentSource({ agents: [agentRecord()] }),
    });
    expect(await outcomeOf(agent, "send_invoice", { user: "controller" })).toBe(
      "granted",
    );
    expect(await outcomeOf(agent, "read_invoice", { user: "outsider" })).toBe(
      "denied:no-delegation",
    );
  });

  it("denies a record whose access list is malformed", async () => {
    for (const principals of [["controller", ""], "controller", [7]]) {
      const agent = agentWith({
        // SAFETY: deliberately a malformed access list to prove the adapter fails closed.
        agents: {
          agent: () => agentRecord({ principals: principals as never }),
        },
      });
      expect(await outcomeOf(agent, "read_invoice", { user: "clerk" })).toBe(
        "denied:no-delegation",
      );
    }
  });
});

describe(mayRunAgent, () => {
  it("answers for the owner and the access list of an active agent only", () => {
    const active = agentRecord();
    expect(mayRunAgent(active, "clerk")).toBe(true);
    expect(mayRunAgent(active, "controller")).toBe(true);
    expect(mayRunAgent(active, "outsider")).toBe(false);
    expect(mayRunAgent(active, "")).toBe(false);
    expect(mayRunAgent(active, null)).toBe(false);
    expect(mayRunAgent(agentRecord({ status: "suspended" }), "clerk")).toBe(
      false,
    );
    expect(mayRunAgent(agentRecord({ status: "archived" }), "clerk")).toBe(
      false,
    );
    expect(mayRunAgent(null, "clerk")).toBe(false);
  });
});
