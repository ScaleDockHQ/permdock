import type { ModelMessage } from "ai";

import { generateText, jsonSchema, tool, wrapLanguageModel } from "ai";
import { MockLanguageModelV4 } from "ai/test";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { AiSdkPermDockOptions } from "../../src/ai-sdk/index.ts";
import type { User } from "../fixtures/quick-start.ts";

import { createPermDock } from "../../src/ai-sdk/index.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import {
  defineOperations,
  memoryApprovalPolicySource,
} from "../../src/index.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";
import { defined } from "../support/defined.ts";

const idInput = z.object({ id: z.string() });
const byId = (args: { readonly id: string }) =>
  args.id === "p1" ? ownPost : otherPost;

const operations = defineOperations(permissions, {
  delete_post: {
    permission: permissions.post.delete,
    data: byId,
    meta: {
      title: "Delete a post",
      description: "Removes one post for good.",
      risk: "high",
      effects: ["delete"],
      reversible: false,
      tags: ["content"],
    },
  },
  publish_post: {
    permission: permissions.post.publish,
    data: byId,
    meta: { title: "Publish a post", effects: ["write", "external"] },
  },
  list_posts: { permission: permissions.post.list },
});

const UNKNOWN =
  "Unknown operation. Call search_operations for the operations you may use.";

type Ran = Readonly<Record<string, unknown>>;

function setup(
  user: User | null,
  options: Partial<AiSdkPermDockOptions<User | null>> = {},
) {
  const ran: Ran[] = [];
  const permdock = createPermDock(policy, {
    subject: () => user,
    operations,
    operationTools: {
      delete_post: tool({
        inputSchema: idInput,
        execute: ({ id }, { toolCallId }) => {
          ran.push({ delete: id, toolCallId });
          return `deleted ${id}`;
        },
      }),
      publish_post: tool({
        inputSchema: idInput,
        execute: ({ id }) => {
          ran.push({ publish: id });
          return `published ${id}`;
        },
      }),
      list_posts: {
        execute: (input: unknown) => {
          ran.push({ list: input });
          return [];
        },
      },
    },
    ...options,
  });
  return { permdock, ran, tools: permdock.operationTools({}) };
}

function call(toolName: string, input: unknown) {
  return { toolCall: { toolName, toolCallId: "call-1", input } };
}

const usage = {
  inputTokens: {
    total: 1,
    noCache: 1,
    cacheRead: undefined,
    cacheWrite: undefined,
  },
  outputTokens: { total: 1, text: 1, reasoning: undefined },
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
      {
        content: [{ type: "text", text: "done" }],
        finishReason: { unified: "stop", raw: undefined },
        usage,
        warnings: [],
      },
    ],
  });
}

function replies(): MockLanguageModelV4 {
  return new MockLanguageModelV4({
    doGenerate: {
      content: [{ type: "text", text: "done" }],
      finishReason: { unified: "stop", raw: undefined },
      usage,
      warnings: [],
    },
  });
}

function approvalIdOf(messages: readonly ModelMessage[]): string | undefined {
  for (const message of messages) {
    if (message.role !== "assistant" || typeof message.content === "string") {
      continue;
    }
    for (const part of message.content) {
      if (part.type === "tool-approval-request") {
        return part.approvalId;
      }
    }
  }
  return undefined;
}

describe("permdock/ai-sdk discovery tools", () => {
  it("answers search_operations from name, title, description and tags", async () => {
    const { tools } = setup(adminUser);
    expect(await tools.search_operations.execute({})).toStrictEqual({
      operations: [
        {
          name: "delete_post",
          title: "Delete a post",
          description: "Removes one post for good.",
          risk: "high",
          effects: ["delete"],
          tags: ["content"],
        },
        {
          name: "publish_post",
          title: "Publish a post",
          effects: ["write", "external"],
        },
        { name: "list_posts" },
      ],
      total: 3,
    });
    const names = async (query: string): Promise<readonly string[]> =>
      (await tools.search_operations.execute({ query })).operations.map(
        (operation) => operation.name,
      );
    expect(await names("for good")).toStrictEqual(["delete_post"]);
    expect(await names("content")).toStrictEqual(["delete_post"]);
    expect(await names("post publish")).toStrictEqual(["publish_post"]);
    expect(await names("list posts")).toStrictEqual(["list_posts"]);
    expect(await names("invoice")).toStrictEqual([]);
    expect(await tools.search_operations.execute({ limit: 1 })).toMatchObject({
      operations: [{ name: "delete_post" }],
      total: 3,
    });
    await expect(tools.search_operations.execute({ limit: 0 })).rejects.toThrow(
      "limit must be a whole number from 1 to 50.",
    );
  });

  it("lists only the operations the caller may use", async () => {
    const names = async (
      found: ReturnType<typeof setup>,
    ): Promise<readonly string[]> =>
      (await found.tools.search_operations.execute({})).operations.map(
        (operation) => operation.name,
      );
    expect(await names(setup(memberUser))).toStrictEqual([
      "delete_post",
      "list_posts",
    ]);
    expect(await names(setup(null))).toStrictEqual([]);
    expect(
      await names(
        setup(adminUser, {
          actor: () => ({ id: "agent-1", kind: "ai-sdk" }),
          delegation: () => ({ scopes: ["post:list"] }),
        }),
      ),
    ).toStrictEqual(["list_posts"]);
    expect(
      await names(
        setup(adminUser, {
          wrap: () => {
            throw new Error("instance unavailable");
          },
        }),
      ),
    ).toStrictEqual([]);
  });

  it("describes an operation the caller may use and no other", async () => {
    const { tools } = setup(memberUser);
    expect(
      await tools.describe_operation.execute({ name: "delete_post" }),
    ).toStrictEqual({
      name: "delete_post",
      title: "Delete a post",
      description: "Removes one post for good.",
      risk: "high",
      effects: ["delete"],
      tags: ["content"],
      permission: "post.delete",
      reversible: false,
      inputSchema: expect.objectContaining({
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
      }),
    });
    expect(
      await tools.describe_operation.execute({ name: "list_posts" }),
    ).toStrictEqual({ name: "list_posts", permission: "post.list" });
    for (const name of ["publish_post", "archive_post", "__proto__", ""]) {
      await expect(tools.describe_operation.execute({ name })).rejects.toThrow(
        UNKNOWN,
      );
    }
  });

  it("decides call_operation as a direct call of the operation it names", async () => {
    const { permdock } = setup(memberUser);
    const { toolApproval } = permdock;
    expect(await toolApproval(call("search_operations", {}))).toBe("approved");
    expect(
      await toolApproval(call("describe_operation", { name: "list_posts" })),
    ).toBe("approved");
    expect(
      await toolApproval(call("call_operation", { name: "list_posts" })),
    ).toBe("approved");
    expect(
      await toolApproval(
        call("call_operation", { name: "publish_post", input: { id: "p1" } }),
      ),
    ).toMatchObject({ type: "denied" });
    expect(
      await toolApproval(
        call("call_operation", { name: "delete_post", input: { id: "p2" } }),
      ),
    ).toMatchObject({ type: "denied" });
    expect(
      await toolApproval(
        call("call_operation", { name: "delete_post", input: { id: "p1" } }),
      ),
    ).toMatchObject({ type: "user-approval", token: expect.any(String) });
  });

  it("decides call_operation with the adapter's untrusted option", async () => {
    const { toolApproval } = setup(adminUser, {
      untrusted: (context) => context["readOutside"] === true,
      approvalPolicies: memoryApprovalPolicySource([
        { effects: ["external"], untrusted: true, approval: "human" },
      ]),
    }).permdock;
    const publish = call("call_operation", {
      name: "publish_post",
      input: { id: "p1" },
    });
    expect(await toolApproval(publish)).toBe("approved");
    expect(
      await toolApproval({
        ...publish,
        runtimeContext: { readOutside: false },
      }),
    ).toBe("approved");
    expect(
      await toolApproval({ ...publish, runtimeContext: { readOutside: true } }),
    ).toMatchObject({ type: "user-approval", token: expect.any(String) });
    expect(
      await toolApproval({
        ...call("call_operation", { name: "list_posts" }),
        runtimeContext: { readOutside: true },
      }),
    ).toBe("approved");
  });

  it("denies a call_operation call that names no operation or carries invalid input", async () => {
    const { toolApproval } = setup(adminUser).permdock;
    for (const input of [
      { name: "archive_post" },
      { name: "__proto__" },
      { name: "call_operation", input: { name: "list_posts" } },
    ]) {
      expect(await toolApproval(call("call_operation", input))).toStrictEqual({
        type: "denied",
        reason: UNKNOWN,
      });
    }
    for (const input of [undefined, "delete_post", {}, { name: 7 }]) {
      expect(await toolApproval(call("call_operation", input))).toStrictEqual({
        type: "denied",
        reason: "name must be an operation name.",
      });
    }
    for (const input of [{ id: 7 }, {}, "p1", undefined]) {
      expect(
        await toolApproval(
          call("call_operation", { name: "delete_post", input }),
        ),
      ).toStrictEqual({
        type: "denied",
        reason: expect.stringMatching(
          /^Invalid input for delete_post: .+ Call describe_operation for its inputSchema\.$/u,
        ),
      });
    }
  });

  it("runs the operation's execute with the parsed input", async () => {
    const { tools, ran } = setup(adminUser);
    const options = { toolCallId: "call-7", messages: [] };
    expect(
      await tools.call_operation.execute(
        { name: "publish_post", input: { id: "p2", extra: true } },
        options,
      ),
    ).toBe("published p2");
    expect(
      await tools.call_operation.execute(
        { name: "delete_post", input: { id: "p1" } },
        options,
      ),
    ).toBe("deleted p1");
    expect(
      await tools.call_operation.execute(
        { name: "list_posts", input: { anything: 1 } },
        options,
      ),
    ).toStrictEqual([]);
    expect(ran).toStrictEqual([
      { publish: "p2" },
      { delete: "p1", toolCallId: "call-7" },
      { list: undefined },
    ]);
  });

  it("never runs an operation the caller cannot use, an unknown one or invalid input", async () => {
    const { tools, ran } = setup(memberUser);
    await expect(
      tools.call_operation.execute({
        name: "publish_post",
        input: { id: "p1" },
      }),
    ).rejects.toThrow(UNKNOWN);
    await expect(
      tools.call_operation.execute({ name: "archive_post" }),
    ).rejects.toThrow(UNKNOWN);
    await expect(
      tools.call_operation.execute({ name: "delete_post", input: { id: 7 } }),
    ).rejects.toThrow("Invalid input for delete_post");
    expect(ran).toStrictEqual([]);
  });

  it("reads the three names as discovery tools only with the operationTools option", async () => {
    const input = { name: "list_posts" };
    const plain = createPermDock(policy, {
      subject: () => adminUser,
      operations,
    });
    expect(
      await plain.toolApproval(call("call_operation", input)),
    ).toMatchObject({ type: "denied" });
    expect(
      await plain.toolApproval(call("search_operations", {})),
    ).toMatchObject({ type: "denied" });
    expect(() => plain.operationTools({})).toThrow(
      "permdock/ai-sdk: operationTools(context) needs the operationTools option.",
    );

    const open = setup(memberUser, { unmapped: "allow" }).permdock;
    expect(
      await open.toolApproval(
        call("call_operation", { name: "publish_post", input: { id: "p1" } }),
      ),
    ).toMatchObject({ type: "denied" });
    expect(await open.toolApproval(call("send_email", {}))).toBe("approved");
  });

  it("refuses operationTools that the operations option cannot back", () => {
    const create = (operationTools: Record<string, unknown>) => () =>
      createPermDock(policy, {
        subject: () => adminUser,
        operations,
        // SAFETY: the malformed maps a JavaScript caller can pass.
        operationTools: operationTools as NonNullable<
          AiSdkPermDockOptions["operationTools"]
        >,
      });
    expect(create({ archive_post: { execute: () => null } })).toThrow(
      "permdock/ai-sdk: operationTools names archive_post, which the operations option does not list.",
    );
    expect(create({ list_posts: {} })).toThrow(
      "permdock/ai-sdk: operationTools.list_posts needs an execute function.",
    );
    expect(create({ list_posts: null })).toThrow(
      "permdock/ai-sdk: operationTools.list_posts needs an execute function.",
    );
    expect(
      create({
        delete_post: {
          inputSchema: jsonSchema({ type: "object" }),
          execute: () => null,
        },
      }),
    ).toThrow(
      "permdock/ai-sdk: operationTools.delete_post.inputSchema must be a Standard Schema; a jsonSchema() or lazy schema is not supported.",
    );
  });
});

describe("permdock/ai-sdk discovery tools inside generateText", () => {
  it("keeps the discovery tools and hides the rest through capabilityMiddleware", async () => {
    const { permdock, tools } = setup(memberUser);
    const model = replies();
    await generateText({
      model: wrapLanguageModel({
        model,
        middleware: permdock.capabilityMiddleware({}),
      }),
      prompt: "hi",
      tools: {
        ...tools,
        publish_post: tool({ inputSchema: idInput, execute: () => "x" }),
      },
    });
    expect(
      model.doGenerateCalls[0]?.tools?.map((next) => next.name),
    ).toStrictEqual([
      "search_operations",
      "describe_operation",
      "call_operation",
    ]);
  });

  it("runs a granted call_operation and skips a denied one", async () => {
    const { permdock, tools, ran } = setup(memberUser);
    const granted = await generateText({
      model: callsTool("call_operation", { name: "list_posts" }),
      prompt: "list",
      tools,
      toolApproval: permdock.toolApproval,
    });
    expect(granted.steps[0]?.toolResults[0]?.output).toStrictEqual([]);
    await generateText({
      model: callsTool("call_operation", {
        name: "publish_post",
        input: { id: "p1" },
      }),
      prompt: "publish p1",
      tools,
      toolApproval: permdock.toolApproval,
    });
    expect(ran).toStrictEqual([{ list: undefined }]);
  });

  it("parks a call_operation that needs approval and runs it once approved", async () => {
    const store = memoryApprovalStore();
    const { permdock, tools, ran } = setup(memberUser, { store });
    const first = await generateText({
      model: callsTool("call_operation", {
        name: "delete_post",
        input: { id: "p1" },
      }),
      prompt: "delete p1",
      tools,
      toolApproval: permdock.toolApproval,
    });
    const approvalId = defined(approvalIdOf(first.finalStep.response.messages));
    expect(ran).toStrictEqual([]);
    const answered: ModelMessage[] = [
      { role: "user", content: "delete p1" },
      ...first.finalStep.response.messages,
      {
        role: "tool",
        content: [
          { type: "tool-approval-response", approvalId, approved: true },
        ],
      },
    ];
    await generateText({
      model: replies(),
      messages: answered,
      tools,
      toolApproval: permdock.toolApproval,
    });
    expect(ran).toStrictEqual([]);

    const { items } = await store.list({ status: "pending" });
    await store.resolve(defined(items[0]).token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });
    await generateText({
      model: replies(),
      messages: answered,
      tools,
      toolApproval: permdock.toolApproval,
    });
    expect(ran).toStrictEqual([{ delete: "p1", toolCallId: "call-1" }]);
  });
});
