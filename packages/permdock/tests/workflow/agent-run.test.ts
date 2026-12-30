import { describe, expect, it } from "vitest";

import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { Principal, Subject } from "../../src/core/subject.ts";
import type {
  StartRunOptions,
  WorkflowPermDockOptions,
} from "../../src/workflow/index.ts";

import { resolveApproval } from "../../src/approvals/helpers.ts";
import { memoryStepStore } from "../../src/approvals/step-store.ts";
import { memoryApprovalStore } from "../../src/approvals/store.ts";
import { memoryApprovalPolicySource } from "../../src/core/approval-policies.ts";
import { defineOperations } from "../../src/core/operations.ts";
import { joseTokenSigner } from "../../src/jwt/signer.ts";
import { joseTokenVerifier } from "../../src/jwt/verifier.ts";
import {
  createPermDock,
  memoryAutomationSource,
} from "../../src/workflow/index.ts";
import {
  permissions,
  person,
  policy,
  userSubject,
} from "../fixtures/automation.ts";

const PRIVATE_JWK = {
  crv: "Ed25519",
  d: "qco_Uh5slpzay2a-eC3woOxpC4DlS6aEzLtBRjrdtd4",
  x: "79ab4WR6Eb9LkefWpmh5ZlvjXg7wqVGNMwIEHQqduIQ",
  kty: "OKP",
  kid: "2026-09",
  alg: "Ed25519",
};
const { d: _d, ...PUBLIC_JWK } = PRIVATE_JWK;
const ISSUER = "https://app.example.com";
const AUDIENCE = "https://runs.example.com";

const signer = joseTokenSigner({
  key: PRIVATE_JWK,
  alg: "Ed25519",
  kid: "2026-09",
  issuer: ISSUER,
  audience: AUDIENCE,
});
const verifier = joseTokenVerifier({
  jwks: { keys: [PUBLIC_JWK] },
  algorithms: ["Ed25519"],
});

const invoices = new Map([
  ["inv_1", { id: "inv_1", orgId: "o_1" }],
  ["inv_2", { id: "inv_2", orgId: "o_1" }],
]);
const rowOf = (input: unknown): unknown => {
  const id: unknown =
    typeof input === "object" && input !== null
      ? Reflect.get(input, "id")
      : undefined;
  if (id === "boom") {
    throw new Error("loader failed");
  }
  return typeof id === "string" ? invoices.get(id) : undefined;
};

const operations = defineOperations(permissions, {
  read_invoice: { permission: permissions.invoice.read, data: rowOf },
  send_invoice: { permission: permissions.invoice.send, data: rowOf },
  delete_invoice: { permission: permissions.invoice.delete, data: rowOf },
});

const agent = {
  id: "agent_1",
  kind: "agent",
  tools: ["read_invoice", "send_invoice"],
};
const delegation = {
  scopes: [
    permissions.invoice.read.scope,
    permissions.invoice.send.scope,
    permissions.invoice.delete.scope,
  ],
};

function setup(extra: Partial<WorkflowPermDockOptions> = {}) {
  const directory = new Map<string, Principal>([
    ["u_1", person("u_1", ["owner"])],
    ["u_9", person("u_9", ["owner"])],
  ]);
  const store = memoryApprovalStore();
  const workflow = createPermDock(policy, {
    signer,
    verifier,
    principals: { principal: (id: string) => directory.get(id) ?? null },
    audience: AUDIENCE,
    issuer: ISSUER,
    store,
    approvalPolicies: memoryApprovalPolicySource([
      { permission: "invoice.send", approval: "human" },
    ]),
    ...extra,
  });
  const ticketFor = async (
    options: Partial<StartRunOptions> = {},
  ): Promise<string> => {
    const started = await workflow.startRun({
      subject: userSubject("u_1", ["owner"]),
      actor: agent,
      delegation,
      ...options,
    });
    if (started.outcome !== "started") {
      throw new Error(`expected a started run: ${JSON.stringify(started)}`);
    }
    return started.ticket;
  };
  return { workflow, directory, store, ticketFor };
}

function claimsOf(token: string): Record<string, unknown> {
  const [, payload = ""] = token.split(".");
  const parsed: unknown = JSON.parse(
    Buffer.from(payload, "base64url").toString("utf8"),
  );
  if (parsed === null || typeof parsed !== "object") {
    throw new TypeError("expected a claims object");
  }
  return { ...parsed };
}

const approver: Subject = userSubject("u_9", ["owner"]);

describe("permdock/workflow: startRun", () => {
  it("signs a ticket for a user and an agent that carries no grant", async () => {
    const { workflow } = setup();
    const started = await workflow.startRun({
      subject: userSubject("u_1", ["owner"]),
      actor: agent,
      delegation,
      run: { requestedBy: "u_1" },
      ttl: 600,
      id: "run_1",
    });
    expect(started).toStrictEqual({
      outcome: "started",
      ticket: expect.any(String),
      run: {
        id: "run_1",
        principal: "u_1",
        actor: { id: "agent_1", kind: "agent" },
        tenant: "o_1",
      },
    });
    expect(Object.isFrozen(started)).toBe(true);
    if (started.outcome !== "started") {
      throw new Error("expected a started run");
    }
    const claims = claimsOf(started.ticket);
    expect(claims).toStrictEqual({
      v: 1,
      iss: ISSUER,
      aud: AUDIENCE,
      sub: "u_1",
      jti: "run_1",
      iat: expect.any(Number),
      exp: expect.any(Number),
      kind: "caller",
      act: { sub: "agent_1", kind: "agent" },
      scope: "invoice:read invoice:send invoice:delete",
      tenant: "o_1",
      binding: { tools: ["read_invoice", "send_invoice"] },
      run: { requested_by: "u_1" },
    });
    expect(Number(claims["exp"]) - Number(claims["iat"])).toBe(600);
  });

  it("defaults the lifetime to expiresIn and the run id to a fresh one", async () => {
    const { workflow, ticketFor } = setup({ expiresIn: 120 });
    const first = claimsOf(await ticketFor());
    const second = claimsOf(await ticketFor());
    expect(Number(first["exp"]) - Number(first["iat"])).toBe(120);
    expect(first["jti"]).not.toBe(second["jti"]);
    expect(first["run"]).toBeUndefined();
    expect(
      await workflow.startRun({
        subject: userSubject("u_1", ["owner"]),
        actor: {
          ...agent,
          tools: Array.from({ length: 256 }, (_, index) => `tool_${index}`),
        },
        delegation,
      }),
    ).toMatchObject({ outcome: "started" });
    expect(
      await workflow.startRun({
        subject: userSubject("u_1", ["owner"]),
        actor: agent,
        delegation,
        ttl: 0,
      }),
    ).toMatchObject({ outcome: "denied", denials: [{ reason: "validation" }] });
  });

  it.each<[string, Partial<Record<keyof StartRunOptions, unknown>>]>([
    ["no principal", { subject: { principal: null, context: {} } }],
    ["no subject", { subject: undefined }],
    [
      "a service principal",
      {
        subject: {
          principal: { ...person("svc", ["owner"]), kind: "service" },
          context: {},
        },
      },
    ],
    [
      "a subject that already acts through an actor",
      {
        subject: userSubject("u_1", ["owner"], {
          actor: { id: "other", kind: "assistant" },
        }),
      },
    ],
    [
      "a subject that is already delegated",
      { subject: userSubject("u_1", ["owner"], { delegation }) },
    ],
    ["no actor", { actor: undefined }],
    ["an actor without a kind", { actor: { id: "agent_1" } }],
    ["an automation actor", { actor: { id: "auto_1", kind: "automation" } }],
    ["a tools value that is no list", { actor: { ...agent, tools: "all" } }],
    [
      "more tools than a ticket carries",
      {
        actor: {
          ...agent,
          tools: Array.from({ length: 257 }, (_, index) => `tool_${index}`),
        },
      },
    ],
    ["no delegation", { delegation: undefined }],
    ["a run another person holds", { run: { requestedBy: "u_2" } }],
    ["a malformed run", { run: { continuedBy: "u_1" } }],
    ["an empty run id", { id: "" }],
  ])("denies %s and never throws", async (_name, override) => {
    const { workflow } = setup();
    const started = await workflow.startRun({
      subject: userSubject("u_1", ["owner"]),
      actor: agent,
      delegation,
      // SAFETY: a JavaScript caller can pass any value for a field.
      ...(override as Partial<StartRunOptions>),
    });
    expect(started).toMatchObject({
      outcome: "denied",
      denials: [{ role: null, reason: "validation" }],
    });
  });

  it("denies when the signer fails", async () => {
    const { workflow } = setup({
      signer: {
        sign: () => {
          throw new Error("key store down");
        },
      },
    });
    expect(
      await workflow.startRun({
        subject: userSubject("u_1", ["owner"]),
        actor: agent,
        delegation,
      }),
    ).toMatchObject({ outcome: "denied", denials: [{ reason: "validation" }] });
  });
});

describe("permdock/workflow: the run of a user and an agent", () => {
  it("reloads the user live on every getPermDock", async () => {
    const { workflow, directory, ticketFor } = setup();
    const ticket = await ticketFor({ run: { requestedBy: "u_1" } });
    const run = await workflow.getPermDock(ticket);
    expect(run.subject.principal).toMatchObject({ id: "u_1", tenant: "o_1" });
    expect(run.subject.actor).toStrictEqual({
      id: "agent_1",
      kind: "agent",
      tools: ["read_invoice", "send_invoice"],
      run: { requestedBy: "u_1" },
    });
    expect(run.can(permissions.invoice.read, invoices.get("inv_1"))).toBe(true);

    directory.set("u_1", person("u_1", []));
    const demoted = await workflow.getPermDock(ticket);
    expect(demoted.can(permissions.invoice.read, invoices.get("inv_1"))).toBe(
      false,
    );
    directory.delete("u_1");
    expect((await workflow.getPermDock(ticket)).subject.principal).toBeNull();
  });

  it("needs no automation source, and then refuses automations", async () => {
    const { workflow } = setup();
    expect(await workflow.start("auto_1")).toMatchObject({
      outcome: "denied",
      denials: [
        { reason: "validation", detail: { cause: "automation-unavailable" } },
      ],
    });
    const other = createPermDock(policy, {
      signer,
      verifier,
      principals: { principal: () => person("u_1", ["owner"]) },
      automations: memoryAutomationSource([
        {
          v: 1,
          id: "auto_1",
          version: 1,
          mode: "publisher",
          principal: "u_1",
          publishedBy: "u_1",
          publishedAt: "2026-10-14T09:00:00.000Z",
          tenant: "o_1",
          operations: ["read_invoice"],
          permissions: ["invoice.read"],
        },
      ]),
      audience: AUDIENCE,
      issuer: ISSUER,
    });
    const started = await other.start("auto_1");
    if (started.outcome !== "started") {
      throw new Error("expected a started automation");
    }
    expect(
      (await workflow.getPermDock(started.ticket)).subject.principal,
    ).toBeNull();
  });
});

describe("permdock/workflow: decideStep", () => {
  it("answers a plain verdict for each outcome", async () => {
    const { workflow, ticketFor } = setup();
    const ticket = await ticketFor({
      delegation: {
        scopes: [
          permissions.invoice.read.scope,
          permissions.invoice.send.scope,
        ],
      },
      actor: { ...agent, tools: [...agent.tools, "delete_invoice"] },
    });
    const granted = await workflow.decideStep(
      ticket,
      operations.read_invoice,
      { id: "inv_1" },
      { stepId: "s1" },
    );
    expect(granted).toStrictEqual({ outcome: "granted" });
    expect(Object.isFrozen(granted)).toBe(true);

    const asked = await workflow.decideStep(
      ticket,
      operations.send_invoice,
      { id: "inv_1" },
      { stepId: "s2" },
    );
    expect(asked).toStrictEqual({
      outcome: "approval-required",
      token: expect.any(String),
      expiresAt: expect.any(String),
    });
    expect(structuredClone(asked)).toStrictEqual(asked);
    expect(JSON.parse(JSON.stringify(asked))).toStrictEqual(asked);

    expect(
      await workflow.decideStep(
        ticket,
        operations.delete_invoice,
        { id: "inv_1" },
        { stepId: "s3" },
      ),
    ).toStrictEqual({ outcome: "denied", reason: "not-delegated" });
  });

  it("denies a tool the agent does not list, a missing row and a failing loader", async () => {
    const { workflow, ticketFor } = setup();
    const ticket = await ticketFor();
    expect(
      await workflow.decideStep(
        ticket,
        operations.delete_invoice,
        { id: "inv_1" },
        { stepId: "s1" },
      ),
    ).toStrictEqual({ outcome: "denied", reason: "agent-tool-not-delegated" });
    expect(
      await workflow.decideStep(
        ticket,
        operations.read_invoice,
        { id: "inv_404" },
        { stepId: "s2" },
      ),
    ).toStrictEqual({ outcome: "denied", reason: "validation" });
    expect(
      await workflow.decideStep(
        ticket,
        operations.read_invoice,
        { id: "boom" },
        { stepId: "s3" },
      ),
    ).toStrictEqual({ outcome: "denied", reason: "closure-error" });
  });

  it.each<[string, unknown, unknown, unknown]>([
    ["no step id", operations.read_invoice, {}, "validation"],
    ["an empty step id", operations.read_invoice, { stepId: "" }, "validation"],
    [
      "a step id that is no string",
      operations.read_invoice,
      { stepId: 7 },
      "validation",
    ],
    ["no options", operations.read_invoice, undefined, "validation"],
    [
      "a string for the operation",
      "read_invoice",
      { stepId: "s1" },
      "validation",
    ],
    ["no operation", undefined, { stepId: "s1" }, "validation"],
    [
      "an operation of another policy",
      {
        name: "read_invoice",
        permission: { ...permissions.invoice.read, key: "other.read" },
        meta: {},
      },
      { stepId: "s1" },
      "validation",
    ],
  ])(
    "denies %s and never throws",
    async (_name, operation, options, reason) => {
      const { workflow, ticketFor } = setup();
      expect(
        await workflow.decideStep(
          await ticketFor(),
          // SAFETY: a JavaScript caller can pass any value.
          operation as never,
          { id: "inv_1" },
          // SAFETY: as above, for the options.
          options as never,
        ),
      ).toStrictEqual({ outcome: "denied", reason });
    },
  );

  it("uses the policy's own permission for an operation that carries a copy", async () => {
    const { workflow, ticketFor } = setup();
    const forged = {
      ...operations.send_invoice,
      permission: { ...permissions.invoice.send, kind: "collection" },
    };
    expect(
      await workflow.decideStep(
        await ticketFor(),
        // SAFETY: the copy tests an operation built outside defineOperations.
        forged as never,
        { id: "inv_404" },
        { stepId: "s1" },
      ),
    ).toStrictEqual({ outcome: "denied", reason: "validation" });
  });

  it("denies a ticket that does not verify, is expired or names a run that ended", async () => {
    const { workflow, ticketFor } = setup();
    const ticket = await ticketFor();
    const decide = (
      using: typeof workflow,
      presented: string,
    ): Promise<unknown> =>
      using.decideStep(
        presented,
        operations.read_invoice,
        { id: "inv_1" },
        { stepId: "s1" },
      );
    const anonymous = { outcome: "denied", reason: "anonymous" };
    expect(await decide(workflow, `${ticket.slice(0, -2)}xx`)).toStrictEqual(
      anonymous,
    );
    expect(await decide(workflow, "")).toStrictEqual(anonymous);
    // SAFETY: a JavaScript caller can pass any value for the ticket.
    expect(await decide(workflow, undefined as never)).toStrictEqual(anonymous);
    const elsewhere = setup({ audience: "https://other.example.com" });
    expect(await decide(elsewhere.workflow, ticket)).toStrictEqual(anonymous);
    const old = await ticketFor({
      ttl: 60,
      now: { epochMilliseconds: Date.now() - 3_600_000 },
    });
    expect(await decide(workflow, old)).toStrictEqual(anonymous);
    const ended = setup({ runs: { live: () => false } });
    expect(await decide(ended.workflow, await ended.ticketFor())).toStrictEqual(
      anonymous,
    );
  });

  it("records the step, the run and the people on the decision event", async () => {
    const events: DecisionEvent[] = [];
    const { workflow, ticketFor } = setup({
      sink: {
        write: (batch) => {
          for (const event of batch) {
            if (event.type === "decision") {
              events.push(event);
            }
          }
        },
      },
    });
    await workflow.decideStep(
      await ticketFor({ id: "run_7", run: { requestedBy: "u_1" } }),
      operations.read_invoice,
      { id: "inv_1" },
      { stepId: "s1" },
    );
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      adapter: "workflow",
      outcome: "granted",
      toolCall: {
        operation: "read_invoice",
        tool: "read_invoice",
        toolCallId: "s1",
        runId: "run_7",
      },
      subject: {
        principal: { id: "u_1" },
        actor: { id: "agent_1", kind: "agent", run: { requestedBy: "u_1" } },
      },
    });
  });
});

describe("invariant 11: a run ticket is bound and carries no grant", () => {
  function tampered(ticket: string, change: Record<string, unknown>): string {
    const [header = "", , signature = ""] = ticket.split(".");
    const payload = Buffer.from(
      JSON.stringify({ ...claimsOf(ticket), ...change }),
    ).toString("base64url");
    return [header, payload, signature].join(".");
  }

  it("refuses a ticket whose person, agent, delegation, tenant or expiry was changed", async () => {
    const { workflow, ticketFor } = setup();
    const ticket = await ticketFor({
      delegation: { scopes: [permissions.invoice.read.scope] },
    });
    for (const change of [
      { sub: "u_9" },
      { act: { sub: "agent_2", kind: "assistant" } },
      { scope: "invoice:read invoice:delete" },
      { tenant: "o_2" },
      { exp: Math.floor(Date.now() / 1000) + 86_400 * 365 },
      { binding: { tools: ["delete_invoice"] } },
    ]) {
      expect(
        (await workflow.getPermDock(tampered(ticket, change))).subject
          .principal,
      ).toBeNull();
    }
    expect((await workflow.getPermDock(ticket)).subject.principal?.id).toBe(
      "u_1",
    );
  });

  it("never takes the person, the agent or the step from the operation's input", async () => {
    const events: DecisionEvent[] = [];
    const { workflow, ticketFor } = setup({
      sink: {
        write: (batch) => {
          for (const event of batch) {
            if (event.type === "decision") {
              events.push(event);
            }
          }
        },
      },
    });
    const ticket = await ticketFor({
      id: "run_1",
      delegation: { scopes: [permissions.invoice.read.scope] },
    });
    const verdict = await workflow.decideStep(
      ticket,
      operations.delete_invoice,
      {
        id: "inv_1",
        subject: { principal: person("u_9", ["owner"]) },
        actor: { id: "root", kind: "user" },
        delegation: { scopes: [permissions.invoice.delete.scope] },
        stepId: "other",
        runId: "run_2",
      },
      { stepId: "s1" },
    );
    expect(verdict).toStrictEqual({
      outcome: "denied",
      reason: "agent-tool-not-delegated",
    });
    await workflow.decideStep(
      ticket,
      operations.send_invoice,
      { id: "inv_1", actor: { id: "root", kind: "user" }, runId: "run_2" },
      { stepId: "s2" },
    );
    expect(events.at(-1)).toMatchObject({
      outcome: "denied",
      toolCall: { toolCallId: "s2", runId: "run_1" },
      subject: {
        principal: { id: "u_1" },
        actor: { id: "agent_1", kind: "agent" },
      },
    });
  });
});

describe("permdock/workflow: decideStep and approvals", () => {
  const send = (
    workflow: ReturnType<typeof setup>["workflow"],
    ticket: string,
    stepId: string,
    id = "inv_1",
  ) => workflow.decideStep(ticket, operations.send_invoice, { id }, { stepId });

  it("asks once, keeps asking while pending and spends the approval once per step", async () => {
    const { workflow, store, ticketFor } = setup();
    const ticket = await ticketFor();
    const asked = await send(workflow, ticket, "s1");
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    expect(await send(workflow, ticket, "s1")).toStrictEqual(asked);
    expect((await store.list({})).items).toHaveLength(1);

    await resolveApproval(store, asked.token, {
      status: "approved",
      by: approver,
    });
    expect(await send(workflow, ticket, "s1")).toStrictEqual({
      outcome: "granted",
    });
    const spentAt = (await store.get(asked.token))?.consumedAt;
    expect(spentAt).toStrictEqual(expect.any(String));

    expect(await send(workflow, ticket, "s1")).toStrictEqual({
      outcome: "granted",
    });
    expect((await store.get(asked.token))?.consumedAt).toBe(spentAt);
    expect((await store.list({})).items).toHaveLength(1);

    expect(await send(workflow, ticket, "s2")).toStrictEqual({
      outcome: "denied",
      reason: "approval",
      detail: "approval-consumed",
    });
    expect(await send(workflow, ticket, "s2", "inv_2")).toMatchObject({
      outcome: "approval-required",
    });
  });

  it("does not let another run of the same user and agent reuse the step", async () => {
    const { workflow, store, ticketFor } = setup();
    const first = await ticketFor();
    const second = await ticketFor();
    const asked = await send(workflow, first, "s1");
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    await resolveApproval(store, asked.token, {
      status: "approved",
      by: approver,
    });
    expect((await send(workflow, first, "s1")).outcome).toBe("granted");
    expect(await send(workflow, second, "s1")).toStrictEqual({
      outcome: "denied",
      reason: "approval",
      detail: "approval-consumed",
    });
    expect((await send(workflow, first, "s1")).outcome).toBe("granted");
  });

  it("denies a replay in a process that lost the step record", async () => {
    const store = memoryApprovalStore();
    const one = setup({ store, steps: memoryStepStore() });
    const two = setup({ store, steps: memoryStepStore() });
    const ticket = await one.ticketFor();
    const asked = await send(one.workflow, ticket, "s1");
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    await resolveApproval(store, asked.token, {
      status: "approved",
      by: approver,
    });
    expect((await send(one.workflow, ticket, "s1")).outcome).toBe("granted");
    expect(await send(two.workflow, ticket, "s1")).toStrictEqual({
      outcome: "denied",
      reason: "approval",
      detail: "approval-consumed",
    });
    const shared = memoryStepStore();
    const three = setup({ store, steps: shared });
    const four = setup({ store, steps: shared });
    const next = await three.ticketFor();
    const again = await send(three.workflow, next, "s1", "inv_2");
    if (again.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    await resolveApproval(store, again.token, {
      status: "approved",
      by: approver,
    });
    expect((await send(three.workflow, next, "s1", "inv_2")).outcome).toBe(
      "granted",
    );
    expect((await send(four.workflow, next, "s1", "inv_2")).outcome).toBe(
      "granted",
    );
  });

  it("decides with the user's rights at the time of the step", async () => {
    const { workflow, directory, store, ticketFor } = setup();
    const ticket = await ticketFor();
    const asked = await send(workflow, ticket, "s1");
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    await resolveApproval(store, asked.token, {
      status: "approved",
      by: approver,
    });
    directory.set("u_1", person("u_1", ["reader"]));
    expect(await send(workflow, ticket, "s1")).toStrictEqual({
      outcome: "denied",
      reason: "no-grant",
    });
    expect((await store.get(asked.token))?.consumedAt).toBeUndefined();
  });

  it("denies a rejected request and asks without a store", async () => {
    const { workflow, store, ticketFor } = setup();
    const ticket = await ticketFor();
    const asked = await send(workflow, ticket, "s1");
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    await resolveApproval(store, asked.token, {
      status: "rejected",
      by: approver,
    });
    expect(await send(workflow, ticket, "s1")).toStrictEqual({
      outcome: "denied",
      reason: "approval",
      detail: "approval-rejected",
    });
    // SAFETY: an explicit `undefined` stands for an option left out.
    const bare = setup({ store: undefined } as never);
    expect(
      await send(bare.workflow, await bare.ticketFor(), "s1"),
    ).toStrictEqual({ outcome: "approval-required", token: asked.token });
  });

  it("refuses the run's user and its agent as the approver", async () => {
    const { workflow, store, ticketFor } = setup();
    const asked = await send(workflow, await ticketFor(), "s1");
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    await expect(
      resolveApproval(store, asked.token, {
        status: "approved",
        by: userSubject("u_1", ["owner"]),
      }),
    ).rejects.toMatchObject({ code: "approver-is-principal" });
    await expect(
      resolveApproval(store, asked.token, {
        status: "approved",
        by: { principal: person("agent_1", ["owner"]), context: {} },
      }),
    ).rejects.toMatchObject({ code: "approver-is-actor" });
  });
});
