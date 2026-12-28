import { describe, expect, it } from "vitest";

import { createPermDock } from "../../src/ai-sdk/index.ts";
import { PermDockDeniedError } from "../../src/core/errors.ts";
import {
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

/**
 * `memberUser` may update `ownPost` and is denied `otherPost`, so the two tools
 * share `post.update` and differ only in the row they load.
 */
const updateOther = {
  permission: permissions.post.update,
  data: () => otherPost,
};
const updateOwn = { permission: permissions.post.update, data: () => ownPost };

describe("permdock/ai-sdk with two tools on one permission", () => {
  it.each([
    ["last", { update_other: updateOther, update_own: updateOwn }],
    ["first", { update_own: updateOwn, update_other: updateOther }],
  ])(
    "never answers needsApproval from the tool registered %s",
    async (_order, operations) => {
      const { needsApproval } = createPermDock(policy, {
        subject: () => memberUser,
        operations,
      });
      const check = needsApproval(permissions.post.update);
      await expect(
        check({ id: "p2" }, { toolCallId: "call-1", messages: [] }),
      ).rejects.toBeInstanceOf(PermDockDeniedError);
      await expect(check({ id: "p2" })).rejects.toMatchObject({
        permission: "post.update",
        message: expect.stringMatching(
          /update_other.*update_own|update_own.*update_other/u,
        ),
      });
    },
  );

  it("does not take the tool name from a tool call in the messages", async () => {
    const { needsApproval } = createPermDock(policy, {
      subject: () => memberUser,
      operations: { update_other: updateOther, update_own: updateOwn },
    });
    await expect(
      needsApproval(permissions.post.update)(
        { id: "p2" },
        {
          toolCallId: "call-1",
          messages: [
            {
              role: "assistant",
              content: [
                {
                  type: "tool-call",
                  toolCallId: "call-1",
                  toolName: "update_own",
                  input: { id: "p1" },
                },
              ],
            },
          ],
        },
      ),
    ).rejects.toBeInstanceOf(PermDockDeniedError);
  });

  it("decides each tool on its own binding through toolApproval", async () => {
    const { toolApproval } = createPermDock(policy, {
      subject: () => memberUser,
      operations: { update_other: updateOther, update_own: updateOwn },
    });
    expect(
      await toolApproval({ toolCall: { toolName: "update_own", input: {} } }),
    ).toBe("approved");
    expect(
      await toolApproval({ toolCall: { toolName: "update_other", input: {} } }),
    ).toMatchObject({ type: "denied" });
  });
});
