import { describe, expect, it } from "vitest";

import { createPermDock } from "../../src/eve/index.ts";
import {
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const delegated = {
  scopes: [permissions.post.read.scope, permissions.post.list.scope],
};

const member = {
  principalId: memberUser.id,
  principalType: "user",
  authenticator: "test",
  attributes: { roles: memberUser.roles },
};

const stranger = {
  principalId: "u9",
  principalType: "user",
  authenticator: "test",
  // SAFETY: an empty role list; the literal would infer never[].
  attributes: { roles: [] as string[] },
};

const subscription = {
  channelName: "github",
  event: "check_suite.completed",
  input: { owner: "acme", repo: "web" },
};

function gate(onEvent = () => "built") {
  const { subscriptionFor } = createPermDock(policy, {
    operations: {},
    delegation: () => delegated,
  });
  return subscriptionFor(permissions.post.list, { onEvent });
}

describe("permdock/eve subscriptionFor", () => {
  it("lets a granted session subscribe", async () => {
    const { onSubscribe } = gate();
    await expect(
      onSubscribe({ auth: member, sessionId: "s1", subscription }),
    ).resolves.toBeUndefined();
  });

  it("refuses a session without the grant, with the denial reason", async () => {
    const { onSubscribe } = gate();
    await expect(
      onSubscribe({ auth: stranger, sessionId: "s1", subscription }),
    ).rejects.toThrow(/denied/iu);
  });

  it("refuses a session with no auth", async () => {
    const { onSubscribe } = gate();
    await expect(
      onSubscribe({ auth: null, sessionId: "s1", subscription }),
    ).rejects.toThrow("no authenticated caller");
  });

  it("refuses when the data loader throws", async () => {
    const { subscriptionFor } = createPermDock(policy, {
      operations: {},
      delegation: () => delegated,
    });
    const { onSubscribe } = subscriptionFor(permissions.post.read, {
      data: () => {
        throw new Error("down");
      },
      onEvent: () => "built",
    });
    await expect(
      onSubscribe({ auth: member, sessionId: "s1", subscription }),
    ).rejects.toThrow(/denied/iu);
  });

  it("checks the row the loader returns for the subscribed input", async () => {
    const { subscriptionFor } = createPermDock(policy, {
      operations: {},
      delegation: () => delegated,
    });
    const seen: unknown[] = [];
    const { onSubscribe } = subscriptionFor(permissions.post.read, {
      data: (input) => {
        seen.push(input);
        return ownPost;
      },
      onEvent: () => "built",
    });
    await onSubscribe({ auth: member, sessionId: "s1", subscription });
    expect(seen).toStrictEqual([subscription.input]);
  });

  it("formats an event for a granted subscriber", async () => {
    const { onEvent } = gate(() => "build finished");
    await expect(
      onEvent({
        auth: member,
        sessionId: "s1",
        event: { id: "e1", name: subscription.event, data: {} },
        subscription: { id: "sub1", ...subscription },
      }),
    ).resolves.toBe("build finished");
  });

  it("drops an event once the subscriber lost the grant", async () => {
    const { onEvent } = gate(() => "build finished");
    await expect(
      onEvent({
        auth: stranger,
        sessionId: "s1",
        event: { id: "e1", name: subscription.event, data: {} },
        subscription: { id: "sub1", ...subscription },
      }),
    ).resolves.toBeNull();
  });
});
