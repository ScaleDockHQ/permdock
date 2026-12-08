import { describe, expect, it } from "vitest";

import type { Decision } from "../../src/core/decision.ts";

import { CLIENT_CAPABILITIES } from "../../src/mcp/mcp-auth.ts";
import { approvalInput } from "../../src/mcp/refusals.ts";

const decision: Extract<Decision, { readonly outcome: "approval-required" }> = {
  outcome: "approval-required",
  grant: {
    role: "clerk",
    permission: "payment.send",
    to: { kind: "role", role: "clerk", scope: "global" },
    approval: {
      by: {
        kind: "any-of",
        of: [
          { kind: "user", id: "cfo" },
          { kind: "role", role: "controller", scope: "global" },
        ],
      },
      stages: [{ by: { kind: "user", id: "ceo" } }],
    },
  },
  reason: "human",
  token: "pd1.token",
};

const context = {
  mcpReq: { envelope: { [CLIENT_CAPABILITIES]: { elicitation: { url: {} } } } },
};

async function message(
  options: Parameters<typeof approvalInput>[0],
): Promise<unknown> {
  const input = await approvalInput(
    { approval: { at: "https://app.example.com/approvals" }, ...options },
    decision,
    undefined,
    context,
    undefined,
  );
  // SAFETY: approvalInput answers the MRTR shape { inputRequests: { approval: { params } } }.
  const requests = input?.["inputRequests"] as
    | { readonly approval: { readonly params: { readonly message: string } } }
    | undefined;
  return requests?.approval.params.message;
}

describe(approvalInput, () => {
  it("names user approvers with the source's display entries, in every stage", async () => {
    const asked: string[][] = [];
    expect(
      await message({
        principals: {
          principal: () => null,
          display: (ids) => {
            asked.push([...ids]);
            return new Map([
              ["cfo", { name: "Dana Cole" }],
              ["ceo", { name: "Eli Park" }],
            ]);
          },
        },
      }),
    ).toBe(
      "payment.send requires approval from one of (Dana Cole (user cfo), controller) and Eli Park (user ceo).",
    );
    expect(asked).toStrictEqual([["cfo", "ceo"]]);
  });

  it("names approvers by id without a source, without display or when display throws", async () => {
    const plain =
      "payment.send requires approval from one of (user cfo, controller) and user ceo.";
    expect(await message({})).toBe(plain);
    expect(await message({ principals: { principal: () => null } })).toBe(
      plain,
    );
    expect(
      await message({
        principals: {
          principal: () => null,
          display: () => {
            throw new Error("directory down");
          },
        },
      }),
    ).toBe(plain);
  });

  it("keeps the configured hint", async () => {
    expect(
      await message({
        approval: { at: "https://app.example.com/approvals", hint: "Ask ops" },
        principals: {
          principal: () => null,
          display: () => new Map([["cfo", { name: "Dana Cole" }]]),
        },
      }),
    ).toBe("Ask ops");
  });
});
