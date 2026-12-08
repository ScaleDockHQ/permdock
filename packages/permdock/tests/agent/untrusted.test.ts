import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { DecisionEvent } from "../../src/index.ts";

import { createPermDock } from "../../src/agent/index.ts";
import {
  allow,
  defineOperations,
  definePermissions,
  definePolicy,
  memoryApprovalPolicySource,
  memoryDecisionSink,
  resource,
  role,
} from "../../src/index.ts";

const Doc = z.object({ id: z.string() });

const permissions = definePermissions({
  doc: resource(Doc, { id: "id", actions: ["read", "send"] }),
});

type User = { readonly id: string; readonly roles: readonly string[] };

const policy = definePolicy(permissions, {
  roles: [
    role("member", [allow(permissions.doc.read), allow(permissions.doc.send)]),
  ],
  subject: (user: User | null) => user,
});

const operations = defineOperations(permissions, {
  read_doc: {
    permission: permissions.doc.read,
    data: (input: { readonly id: string }) => ({ id: input.id }),
    meta: { risk: "low", effects: ["read"] },
  },
  send_doc: {
    permission: permissions.doc.send,
    data: (input: { readonly id: string }) => ({ id: input.id }),
    meta: { risk: "high", effects: ["external"] },
  },
});

type Context = { readonly user: User; readonly readOutside?: boolean };

const user: User = { id: "u1", roles: ["member"] };

const approvalPolicies = memoryApprovalPolicySource([
  { effects: ["external"], untrusted: true, approval: "human" },
]);

function agentWith(
  untrusted?: boolean | ((context: Context) => boolean | Promise<boolean>),
  sink = memoryDecisionSink(),
) {
  return createPermDock(policy, {
    subject: (context: Context) => context.user,
    operations,
    approvalPolicies,
    sink,
    ...(untrusted === undefined ? {} : { untrusted }),
  });
}

describe("agent adapters: the untrusted option", () => {
  it("leaves every call trusted without the option", async () => {
    const agent = agentWith();
    const sent = await agent.decideOperation(
      "send_doc",
      { id: "d1" },
      { user },
    );
    expect(sent.outcome).toBe("granted");
  });

  it("parks an external operation once the run has read outside content", async () => {
    const agent = agentWith((context) => context.readOutside === true);
    const before = await agent.decideOperation(
      "send_doc",
      { id: "d1" },
      { user, readOutside: false },
    );
    expect(before.outcome).toBe("granted");
    const after = await agent.decideOperation(
      "send_doc",
      { id: "d1" },
      { user, readOutside: true },
    );
    expect(after.outcome).toBe("approval-required");
    const read = await agent.decideOperation(
      "read_doc",
      { id: "d1" },
      { user, readOutside: true },
    );
    expect(read.outcome).toBe("granted");
  });

  it("reads the option on every call, so one run can turn untrusted", async () => {
    const context = { user, readOutside: false };
    const agent = agentWith((given) => given.readOutside === true);
    const first = await agent.decideOperation(
      "send_doc",
      { id: "d1" },
      context,
    );
    context.readOutside = true;
    const second = await agent.decideOperation(
      "send_doc",
      { id: "d1" },
      context,
    );
    expect([first.outcome, second.outcome]).toStrictEqual([
      "granted",
      "approval-required",
    ]);
  });

  it("takes a constant and awaits a promise", async () => {
    const always = await agentWith(true).decideOperation(
      "send_doc",
      { id: "d1" },
      { user },
    );
    expect(always.outcome).toBe("approval-required");
    const never = await agentWith(false).decideOperation(
      "send_doc",
      { id: "d1" },
      { user },
    );
    expect(never.outcome).toBe("granted");
    const later = await agentWith(() => Promise.resolve(true)).decideOperation(
      "send_doc",
      { id: "d1" },
      { user },
    );
    expect(later.outcome).toBe("approval-required");
  });

  it("counts a throw, a rejection and a non-boolean as untrusted", async () => {
    const failing: readonly (() => boolean | Promise<boolean>)[] = [
      () => {
        throw new Error("no run state");
      },
      () => Promise.reject(new Error("no run state")),
      // SAFETY: stands for an option that answers something other than a boolean.
      () => undefined as unknown as boolean,
      // SAFETY: as above.
      () => "no" as unknown as boolean,
    ];
    for (const untrusted of failing) {
      const verdict = await agentWith(untrusted).decideOperation(
        "send_doc",
        { id: "d1" },
        { user },
      );
      expect(verdict.outcome).toBe("approval-required");
    }
  });

  it("parks under the same token tokenFor names", async () => {
    const agent = agentWith(true);
    const verdict = await agent.decideOperation(
      "send_doc",
      { id: "d1" },
      { user },
    );
    const token = await agent.tokenFor("send_doc", { id: "d1" }, { user });
    expect(verdict.outcome).toBe("approval-required");
    expect(token).toBe(
      verdict.outcome === "approval-required" ? verdict.token : undefined,
    );
  });

  it("records untrusted on the decision event", async () => {
    const sink = memoryDecisionSink();
    const agent = agentWith((context) => context.readOutside === true, sink);
    await agent.decideOperation("read_doc", { id: "d1" }, { user });
    await agent.decideOperation(
      "read_doc",
      { id: "d1" },
      { user, readOutside: true },
    );
    // SAFETY: the sink holds only the two decision events written above.
    const events = sink.events() as readonly DecisionEvent[];
    expect(events.map((event) => event.untrusted)).toStrictEqual([
      undefined,
      true,
    ]);
  });
});
