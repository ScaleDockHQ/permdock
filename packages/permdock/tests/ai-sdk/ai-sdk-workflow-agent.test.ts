import type { AssistantModelMessage, ModelMessage } from "ai";

import { WorkflowAgent } from "@ai-sdk/workflow";
import { jsonSchema, tool } from "ai";
import { MockLanguageModelV4 } from "ai/test";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import type { AiSdkContext } from "../../src/ai-sdk/index.ts";

import { createPermDock } from "../../src/ai-sdk/index.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";
import { defined } from "../support/defined.ts";

type AssistantPart = Exclude<AssistantModelMessage["content"], string>[number];

const SECRET = "PERMDOCK_TEST_TOOL_APPROVAL_SECRET";
const signed = {
  experimental_toolApprovalSecret: { environmentVariable: SECRET },
};

const usage = {
  inputTokens: {
    total: 1,
    noCache: 1,
    cacheRead: undefined,
    cacheWrite: undefined,
  },
  outputTokens: { total: 1, text: 1, reasoning: undefined },
};

const done = {
  content: [{ type: "text" as const, text: "done" }],
  finishReason: { unified: "stop" as const, raw: undefined },
  usage,
  warnings: [],
};

function callsTool(toolName: string, input: unknown): MockLanguageModelV4 {
  return new MockLanguageModelV4({
    doGenerate: [
      {
        content: [
          {
            type: "tool-call",
            toolCallId: "call-1",
            toolName,
            input: JSON.stringify(input),
          },
        ],
        finishReason: { unified: "tool-calls", raw: undefined },
        usage,
        warnings: [],
      },
      done,
    ],
  });
}

function replies(): MockLanguageModelV4 {
  return new MockLanguageModelV4({ doGenerate: done });
}

const input = jsonSchema<{ readonly id: string }>({
  type: "object",
  properties: { id: { type: "string" } },
  required: ["id"],
});

// SAFETY: every tool call in this file passes an object args with an optional id.
const post = (args: unknown) =>
  (args as { readonly id?: string }).id === "p1" ? ownPost : otherPost;

/**
 * `memberUser` may update `p1`, needs approval to delete it and may never
 * publish. `contexts` is every context the subject was read from.
 */
function permdock() {
  const store = memoryApprovalStore();
  const contexts: AiSdkContext[] = [];
  const { toolApproval } = createPermDock(policy, {
    subject: (context) => {
      contexts.push(context);
      return context["user"];
    },
    operations: {
      delete_post: { permission: permissions.post.delete, data: post },
      publish_post: { permission: permissions.post.publish, data: post },
      update_post: { permission: permissions.post.update, data: post },
    },
    store,
  });
  return { store, contexts, toolApproval };
}

function rewrite(
  messages: readonly ModelMessage[],
  change: (part: AssistantPart) => AssistantPart,
): ModelMessage[] {
  return messages.map((message) =>
    message.role === "assistant" && typeof message.content !== "string"
      ? { ...message, content: message.content.map(change) }
      : message,
  );
}

function requestOf(messages: readonly ModelMessage[]) {
  for (const message of messages) {
    if (message.role !== "assistant" || typeof message.content === "string") {
      continue;
    }
    for (const part of message.content) {
      if (part.type === "tool-approval-request") {
        return part;
      }
    }
  }
  return undefined;
}

/** The conversation after the user approved the request in `messages`. */
function approve(messages: readonly ModelMessage[]): ModelMessage[] {
  return [
    { role: "user", content: "go" },
    ...messages,
    {
      role: "tool",
      content: [
        {
          type: "tool-approval-response",
          approvalId: defined(requestOf(messages)).approvalId,
          approved: true,
        },
      ],
    },
  ];
}

/** What the model was told about the tool call: the last tool result it read. */
function toolOutput(model: MockLanguageModelV4): unknown {
  const last = model.doGenerateCalls[0]?.prompt.at(-1);
  if (last?.role !== "tool") {
    return undefined;
  }
  const [part] = last.content;
  return part?.type === "tool-result" ? part.output : undefined;
}

async function approveInStore(
  store: ReturnType<typeof memoryApprovalStore>,
): Promise<void> {
  const { items } = await store.list({ status: "pending" });
  await store.resolve(defined(items[0]).token, {
    status: "approved",
    by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
  });
}

describe("permdock/ai-sdk toolApproval on a WorkflowAgent", () => {
  beforeAll(() => {
    vi.stubEnv(SECRET, "a secret only this test file knows");
  });

  afterAll(() => {
    vi.unstubAllEnvs();
  });

  it("runs a granted tool call", async () => {
    const { toolApproval } = permdock();
    const execute = vi.fn<(args: { readonly id: string }) => string>(
      () => "updated",
    );
    const result = await new WorkflowAgent({
      model: callsTool("update_post", { id: "p1" }),
      tools: { update_post: tool({ inputSchema: input, execute }) },
      toolApproval,
      runtimeContext: { user: memberUser },
    }).generate({ prompt: "update p1" });
    expect(execute).toHaveBeenCalledTimes(1);
    expect(execute.mock.calls[0]?.[0]).toStrictEqual({ id: "p1" });
    expect(result.text).toBe("done");
  });

  it("tells the model why a denied call did not run", async () => {
    const { toolApproval } = permdock();
    const execute = vi.fn<() => string>(() => "published");
    const model = callsTool("publish_post", { id: "p1" });
    await new WorkflowAgent({
      model,
      tools: { publish_post: tool({ inputSchema: input, execute }) },
      toolApproval,
      runtimeContext: { user: memberUser },
    }).generate({ prompt: "publish p1" });
    expect(execute).not.toHaveBeenCalled();
    const last = model.doGenerateCalls[1]?.prompt.at(-1);
    expect(last).toMatchObject({
      role: "tool",
      content: [
        {
          type: "tool-result",
          toolCallId: "call-1",
          output: {
            type: "execution-denied",
            reason: expect.stringContaining("post.publish denied"),
          },
        },
      ],
    });
  });

  it("stops on an approval request and records it in the store", async () => {
    const { store, toolApproval } = permdock();
    const execute = vi.fn<() => string>(() => "deleted");
    const model = callsTool("delete_post", { id: "p1" });
    const result = await new WorkflowAgent({
      model,
      tools: { delete_post: tool({ inputSchema: input, execute }) },
      toolApproval,
      runtimeContext: { user: memberUser },
    }).generate({ prompt: "delete p1" });
    expect(execute).not.toHaveBeenCalled();
    expect(model.doGenerateCalls).toHaveLength(1);
    expect(requestOf(result.finalStep.response.messages)).toMatchObject({
      toolCallId: "call-1",
    });
    const { items } = await store.list({ status: "pending" });
    expect(items).toMatchObject([
      {
        permission: "post.delete",
        resource: { type: "post", id: "p1" },
        adapter: "ai-sdk",
      },
    ]);
  });

  it("does not run a call the user approved and the store did not", async () => {
    const { toolApproval } = permdock();
    const execute = vi.fn<() => string>(() => "deleted");
    const tools = { delete_post: tool({ inputSchema: input, execute }) };
    const options = {
      tools,
      toolApproval,
      runtimeContext: { user: memberUser },
    };
    const first = await new WorkflowAgent({
      ...options,
      model: callsTool("delete_post", { id: "p1" }),
    }).generate({ prompt: "delete p1" });
    const model = replies();
    await new WorkflowAgent({ ...options, model }).generate({
      messages: approve(first.finalStep.response.messages),
    });
    expect(execute).not.toHaveBeenCalled();
    expect(toolOutput(model)).toMatchObject({
      value: expect.stringContaining("No approval is recorded"),
    });
  });

  it("reads the subject from runtimeContext, not from a tool's toolsContext entry", async () => {
    const { contexts, toolApproval } = permdock();
    const execute = vi.fn<() => string>(() => "published");
    await new WorkflowAgent({
      model: callsTool("publish_post", { id: "p2" }),
      tools: {
        publish_post: tool({
          inputSchema: input,
          contextSchema: jsonSchema<{ readonly user: typeof adminUser }>({
            type: "object",
          }),
          execute,
        }),
      },
      toolApproval,
      runtimeContext: { user: memberUser },
      toolsContext: { publish_post: { user: adminUser } },
    }).generate({ prompt: "publish p2" });
    expect(execute).not.toHaveBeenCalled();
    expect(contexts.length).toBeGreaterThan(0);
    expect(contexts.map((context) => context["user"])).toStrictEqual(
      contexts.map(() => memberUser),
    );
  });

  describe("with experimental_toolApprovalSecret", () => {
    /**
     * The tool declares `needsApproval`, so the agent asks `toolApproval` once
     * when it resumes; see the last test of this file.
     */
    function agentOf(
      model: MockLanguageModelV4,
      toolApproval: ReturnType<typeof permdock>["toolApproval"],
      execute: () => string,
      secret: object = signed,
    ) {
      return new WorkflowAgent({
        model,
        tools: {
          delete_post: tool({
            inputSchema: input,
            execute,
            // oxlint-disable-next-line typescript/no-deprecated -- the agent checks a resumed call once only for a tool that declares needsApproval
            needsApproval: true,
          }),
        },
        toolApproval,
        runtimeContext: { user: memberUser },
        ...secret,
      });
    }

    it("runs a signed approval the store holds, once", async () => {
      const { store, toolApproval } = permdock();
      const execute = vi.fn<() => string>(() => "deleted");
      const first = await agentOf(
        callsTool("delete_post", { id: "p1" }),
        toolApproval,
        execute,
      ).generate({ prompt: "delete p1" });
      const { messages } = first.finalStep.response;
      expect(requestOf(messages)?.signature).toStrictEqual(expect.any(String));
      await approveInStore(store);

      const model = replies();
      await agentOf(model, toolApproval, execute).generate({
        messages: approve(messages),
      });
      expect(execute).toHaveBeenCalledTimes(1);
      expect(toolOutput(model)).toStrictEqual({
        type: "text",
        value: "deleted",
      });

      await agentOf(replies(), toolApproval, execute).generate({
        messages: approve(messages),
      });
      expect(execute).toHaveBeenCalledTimes(1);
    });

    it("refuses a tampered signature and leaves the recorded approval unspent", async () => {
      const { store, toolApproval } = permdock();
      const execute = vi.fn<() => string>(() => "deleted");
      const first = await agentOf(
        callsTool("delete_post", { id: "p1" }),
        toolApproval,
        execute,
      ).generate({ prompt: "delete p1" });
      const { messages } = first.finalStep.response;
      await approveInStore(store);

      const model = replies();
      await agentOf(model, toolApproval, execute).generate({
        messages: approve(
          rewrite(messages, (part) =>
            part.type === "tool-approval-request"
              ? { ...part, signature: "AAAA" }
              : part,
          ),
        ),
      });
      expect(execute).not.toHaveBeenCalled();
      expect(toolOutput(model)).toMatchObject({
        value: expect.stringContaining("invalid signature"),
      });

      await agentOf(replies(), toolApproval, execute).generate({
        messages: approve(messages),
      });
      expect(execute).toHaveBeenCalledTimes(1);
    });

    it.each([
      ["the signature", signed, "invalid signature"],
      ["the approval token without a secret", {}, "No approval is recorded"],
    ])(
      "refuses an approval moved to other arguments by %s",
      async (_check, secret, reason) => {
        const { store, toolApproval } = permdock();
        const execute = vi.fn<() => string>(() => "deleted");
        const first = await agentOf(
          callsTool("delete_post", { id: "p1" }),
          toolApproval,
          execute,
          secret,
        ).generate({ prompt: "delete p1" });
        await approveInStore(store);

        const model = replies();
        await agentOf(model, toolApproval, execute, secret).generate({
          messages: approve(
            rewrite(first.finalStep.response.messages, (part) =>
              part.type === "tool-call"
                ? { ...part, input: { id: "p1", force: true } }
                : part,
            ),
          ),
        });
        expect(execute).not.toHaveBeenCalled();
        expect(toolOutput(model)).toMatchObject({
          value: expect.stringContaining(reason),
        });
      },
    );
  });

  // The limit `adapters/ai-sdk.mdx` states: for a tool without needsApproval,
  // the agent asks toolApproval twice on resume, and an approval is single use.
  it("does not run an approved call of a tool without needsApproval", async () => {
    const { store, toolApproval } = permdock();
    const answers: unknown[] = [];
    const counted: typeof toolApproval = async (call) => {
      const answer = await toolApproval(call);
      answers.push(answer);
      return answer;
    };
    const execute = vi.fn<() => string>(() => "deleted");
    const tools = { delete_post: tool({ inputSchema: input, execute }) };
    const options = {
      tools,
      toolApproval: counted,
      runtimeContext: { user: memberUser },
    };
    const first = await new WorkflowAgent({
      ...options,
      model: callsTool("delete_post", { id: "p1" }),
    }).generate({ prompt: "delete p1" });
    await approveInStore(store);

    await new WorkflowAgent({ ...options, model: replies() }).generate({
      messages: approve(first.finalStep.response.messages),
    });
    expect(answers).toMatchObject([
      { type: "user-approval" },
      "approved",
      { type: "denied" },
    ]);
    expect(execute).not.toHaveBeenCalled();
  });
});
