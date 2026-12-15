import { Hono } from "hono";
import { streamSSE } from "hono/streaming";
import { getPermDock } from "permdock";
import {
  approvalInterrupt,
  interruptedRun,
  resumeInterrupts,
} from "permdock/ag-ui";
import { memoryApprovalStore, resumeDecision } from "permdock/approvals";
import { z } from "zod";

import { ownPost, permissions } from "./permissions.ts";
import { memberUser, policy } from "./policy.ts";

const RunAgentInput = z.looseObject({
  threadId: z.string(),
  runId: z.string(),
  messages: z.array(z.unknown()),
  resume: z.array(z.unknown()).optional(),
});

const store = memoryApprovalStore();

/** The one tool this agent has: delete post `p1`. */
async function deletePost(
  run: { readonly threadId: string; readonly runId: string },
  resume: unknown,
): Promise<object> {
  // A real app takes the user from its verified session.
  const permdock = await getPermDock(policy, memberUser);
  const { subject } = permdock;
  const [answer] = await resumeInterrupts(store, resume, { subject });
  if (answer?.status === "abandoned" || answer?.status === "refused") {
    return {
      type: "RUN_FINISHED",
      ...run,
      outcome: { type: "success" },
      result: { deleted: false },
    };
  }
  const decision = await resumeDecision({
    decision: permdock.decide(permissions.post.delete, ownPost),
    permission: permissions.post.delete,
    resource: { type: "post", id: ownPost.id },
    subject,
    store,
    adapter: "ag-ui",
    token: answer?.status === "approved" ? answer.token : undefined,
  });
  if (decision.outcome === "approval-required") {
    const request = await store.get(decision.token);
    if (request !== null) {
      return interruptedRun(run, [
        approvalInterrupt(request, { toolCallId: "call-1" }),
      ]);
    }
  }
  return {
    type: "RUN_FINISHED",
    ...run,
    outcome: { type: "success" },
    result: { deleted: decision.outcome === "granted" },
  };
}

export const app = new Hono();

app.get("/health", (c) => c.json({ ok: true }));

app.post("/agent", async (c) => {
  const input = RunAgentInput.safeParse(await c.req.json());
  if (!input.success) {
    return c.json({ title: "Not a RunAgentInput" }, 400);
  }
  const run = { threadId: input.data.threadId, runId: input.data.runId };
  return streamSSE(c, async (stream) => {
    const send = async (event: object): Promise<void> => {
      await stream.writeSSE({ data: JSON.stringify(event) });
    };
    await send({ type: "RUN_STARTED", ...run });
    await send(await deletePost(run, input.data.resume));
  });
});
