import { describe, expect, it } from "vitest";

import { blockToolApproval } from "../../src/better-supabase/index.ts";

const call = (toolName: string, runtimeContext?: unknown) => ({
  toolCall: { toolName, toolCallId: "call_1", input: {} },
  runtimeContext,
});

function policiesOf(
  policies: Readonly<Record<string, string>>,
  seen: string[] = [],
) {
  return {
    policies: (organizationId: string) => {
      seen.push(organizationId);
      return Promise.resolve({ ok: true as const, data: policies });
    },
  };
}

describe(blockToolApproval, () => {
  const approvals = policiesOf({
    list_posts: "auto",
    delete_post: "ask",
    drop_table: "deny",
    odd: "sometimes",
  });

  it("maps auto, ask and deny, and leaves a tool with no policy to the SDK", async () => {
    const approve = blockToolApproval(approvals, { tenant: "o_1" });
    await expect(approve(call("list_posts"))).resolves.toBe("approved");
    await expect(approve(call("delete_post"))).resolves.toStrictEqual({
      type: "user-approval",
      reason: "The tenant's policy asks before delete_post runs.",
    });
    await expect(approve(call("drop_table"))).resolves.toStrictEqual({
      type: "denied",
      reason: "The tenant's policy denies drop_table.",
    });
    await expect(approve(call("unknown_tool"))).resolves.toBeUndefined();
    await expect(approve(call("toString"))).resolves.toBeUndefined();
  });

  it("denies an unknown policy", async () => {
    const approve = blockToolApproval(approvals, { tenant: "o_1" });
    await expect(approve(call("odd"))).resolves.toMatchObject({
      type: "denied",
    });
  });

  it("reads the tenant from the call", async () => {
    const seen: string[] = [];
    const approve = blockToolApproval(policiesOf({ a: "auto" }, seen), {
      // SAFETY: the test passes a runtimeContext object with a tenant.
      tenant: (given) =>
        (given.runtimeContext as { readonly tenant?: string }).tenant,
    });
    await expect(approve(call("a", { tenant: "o_9" }))).resolves.toBe(
      "approved",
    );
    expect(seen).toStrictEqual(["o_9"]);
  });

  it("denies without a tenant, on a throwing tenant and on a failed read", async () => {
    const none = blockToolApproval(approvals, { tenant: () => undefined });
    await expect(none(call("list_posts"))).resolves.toMatchObject({
      type: "denied",
    });
    const throwing = blockToolApproval(approvals, {
      tenant: () => {
        throw new Error("no session");
      },
    });
    await expect(throwing(call("list_posts"))).resolves.toMatchObject({
      type: "denied",
    });
    const failed = blockToolApproval(
      {
        policies: () =>
          Promise.resolve({ ok: false as const, error: new Error("down") }),
      },
      { tenant: "o_1" },
    );
    await expect(failed(call("list_posts"))).resolves.toMatchObject({
      type: "denied",
    });
    const rejecting = blockToolApproval(
      { policies: () => Promise.reject(new Error("down")) },
      { tenant: "o_1" },
    );
    await expect(rejecting(call("list_posts"))).resolves.toMatchObject({
      type: "denied",
    });
  });
});
