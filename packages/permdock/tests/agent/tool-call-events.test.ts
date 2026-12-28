import { describe, expect, it } from "vitest";

import type { DecisionEvent, PermDockWrap } from "../../src/index.ts";

import { createPermDock as createAgent } from "../../src/agent/index.ts";
import { createPermDock as createAiSdk } from "../../src/ai-sdk/index.ts";
import { createPermDock as createClaudeAgent } from "../../src/claude-agent/index.ts";
import { createPermDock as createEve } from "../../src/eve/index.ts";
import { createPermDock as createOpenAi } from "../../src/openai/index.ts";
import { memberUser, policy, postTools } from "../fixtures/quick-start.ts";

/** A `wrap` option that records the `toolCall` of every decision event. */
function recorder(): {
  readonly wrap: PermDockWrap;
  readonly calls: unknown[];
} {
  const calls: unknown[] = [];
  return {
    calls,
    wrap: (permdock) => {
      permdock.on("decision", (event) => {
        // SAFETY: the "decision" channel carries decision events only.
        calls.push((event as DecisionEvent).toolCall);
      });
      return permdock;
    },
  };
}

const signal = new AbortController().signal;

describe("agent adapters name the tool call on the decision event", () => {
  it("permdock/agent: the operation, and the ids the caller passes", async () => {
    const { wrap, calls } = recorder();
    const permdock = createAgent(policy, {
      subject: (context: { readonly user: typeof memberUser }) => context.user,
      operations: postTools(),
      wrap,
    });
    await permdock.decideOperation("list_posts", {}, { user: memberUser });
    await permdock.decideOperation(
      "delete_post",
      { id: "p1" },
      { user: memberUser },
      { toolCall: { toolCallId: "call-1", runId: "run-1" } },
    );
    await permdock.tokenFor("delete_post", { id: "p1" }, { user: memberUser });
    expect(calls).toStrictEqual([
      { operation: "list_posts", tool: "list_posts" },
      {
        operation: "delete_post",
        tool: "delete_post",
        toolCallId: "call-1",
        runId: "run-1",
      },
      { operation: "delete_post", tool: "delete_post" },
    ]);
  });

  it("permdock/ai-sdk: the SDK's tool call id, and the discovery tool of a call_operation call", async () => {
    const { wrap, calls } = recorder();
    const { toolApproval, needsApproval } = createAiSdk(policy, {
      subject: (context) => context["user"],
      operations: postTools(),
      operationTools: { list_posts: { execute: () => [] } },
      wrap,
    });
    const runtimeContext = { user: memberUser };
    await toolApproval({
      toolCall: { toolName: "list_posts", toolCallId: "call-1", input: {} },
      runtimeContext,
    });
    await toolApproval({
      toolCall: {
        toolName: "call_operation",
        toolCallId: "call-2",
        input: { name: "list_posts" },
      },
      runtimeContext: { ...runtimeContext, permdockStep: "run-7" },
    });
    await needsApproval(postTools().list_posts.permission)(
      {},
      { toolCallId: "call-3", context: runtimeContext },
    );
    expect(calls).toStrictEqual([
      { operation: "list_posts", tool: "list_posts", toolCallId: "call-1" },
      {
        operation: "list_posts",
        tool: "call_operation",
        toolCallId: "call-2",
        runId: "run-7",
      },
      { operation: "list_posts", tool: "list_posts", toolCallId: "call-3" },
    ]);
  });

  it("permdock/claude-agent: the tool use id and the session", async () => {
    const { wrap, calls } = recorder();
    const { canUseTool, permissionRequestHook } = createClaudeAgent(policy, {
      subject: () => memberUser,
      operations: postTools(),
      wrap,
    });
    await canUseTool("list_posts", {}, { signal, toolUseID: "toolu-1" });
    await permissionRequestHook(
      {
        hook_event_name: "PermissionRequest",
        session_id: "session-1",
        tool_name: "list_posts",
        tool_input: {},
      },
      "toolu-2",
    );
    expect(calls).toStrictEqual([
      { operation: "list_posts", tool: "list_posts", toolCallId: "toolu-1" },
      {
        operation: "list_posts",
        tool: "list_posts",
        toolCallId: "toolu-2",
        runId: "session-1",
      },
    ]);
  });

  it("permdock/openai: the call id of the interruption", async () => {
    const { wrap, calls } = recorder();
    const { resolveInterruptions } = createOpenAi(policy, {
      subject: (context) => context.user,
      operations: postTools(),
      wrap,
    });
    const context = { user: memberUser };
    await resolveInterruptions(
      { approve: () => undefined, reject: () => undefined },
      [
        {
          type: "tool_approval_item",
          name: "list_posts",
          arguments: "{}",
          rawItem: { type: "function_call", callId: "call-2" },
        },
      ],
      { context },
    );
    expect(calls).toStrictEqual([
      { operation: "list_posts", tool: "list_posts", toolCallId: "call-2" },
    ]);
  });

  it("permdock/eve: the call id and the session", async () => {
    const { wrap, calls } = recorder();
    const { approval } = createEve(policy, {
      subject: () => memberUser,
      operations: postTools(),
      wrap,
    });
    await approval.request({
      session: { id: "session-1", auth: { initiator: null, current: null } },
      callId: "call-1",
      toolName: "list_posts",
      toolInput: {},
    });
    expect(calls).toStrictEqual([
      {
        operation: "list_posts",
        tool: "list_posts",
        toolCallId: "call-1",
        runId: "session-1",
      },
    ]);
  });
});
