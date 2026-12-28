import { describe, expect, it } from "vitest";

import type { AgentCall } from "../../src/agent/index.ts";

import { createPermDock } from "../../src/agent/index.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import {
  adminUser,
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";
import { defined } from "../support/defined.ts";

type Context = { readonly user: typeof memberUser; readonly batch?: string };

const member: Context = { user: memberUser };
const approver = {
  principal: { id: adminUser.id, roles: adminUser.roles },
  context: {},
};

/** Two operations on one permission, one row and the same arguments. */
function agent(fingerprint?: (call: AgentCall<Context>) => string | undefined) {
  const store = memoryApprovalStore();
  const permdock = createPermDock(policy, {
    subject: (context: Context) => context.user,
    operations: {
      delete_post: { permission: permissions.post.delete, data: () => ownPost },
      archive_post: {
        permission: permissions.post.delete,
        data: () => ownPost,
      },
    },
    store,
    ...(fingerprint === undefined ? {} : { fingerprint }),
  });
  return { store, permdock };
}

describe("the approval token of an agent call", () => {
  it("differs between two operations on one permission, row and arguments", async () => {
    const { permdock } = agent();
    const remove = await permdock.tokenFor("delete_post", { id: "p1" }, member);
    const archive = await permdock.tokenFor(
      "archive_post",
      { id: "p1" },
      member,
    );
    expect(remove).toStrictEqual(expect.any(String));
    expect(archive).toStrictEqual(expect.any(String));
    expect(archive).not.toBe(remove);
  });

  it("does not run another operation on an approval given for one", async () => {
    const { store, permdock } = agent();
    const asked = await permdock.decideOperation(
      "delete_post",
      { id: "p1" },
      member,
    );
    expect(asked.outcome).toBe("approval-required");
    const { items } = await store.list({ status: "pending" });
    const pending = defined(items[0]);
    await store.resolve(pending.token, { status: "approved", by: approver });

    const other = await permdock.decideOperation(
      "archive_post",
      { id: "p1" },
      member,
    );
    expect(other.outcome).toBe("approval-required");
    expect((await store.get(pending.token))?.consumedAt).toBeUndefined();
    expect(
      (await permdock.decideOperation("delete_post", { id: "p1" }, member))
        .outcome,
    ).toBe("granted");
  });

  it("is the token tokenFor answers for the same call", async () => {
    const { permdock } = agent();
    const asked = await permdock.decideOperation(
      "delete_post",
      { id: "p1" },
      member,
    );
    expect(asked.outcome === "approval-required" && asked.token).toBe(
      await permdock.tokenFor("delete_post", { id: "p1" }, member),
    );
  });
});

describe("the fingerprint option of an agent adapter", () => {
  it("receives the operation, its input, the loaded row and the context", async () => {
    const calls: AgentCall<Context>[] = [];
    const { permdock } = agent((call) => {
      calls.push(call);
      return undefined;
    });
    await permdock.decideOperation("delete_post", { id: "p1" }, member);
    expect(calls).toStrictEqual([
      {
        operation: "delete_post",
        input: { id: "p1" },
        data: ownPost,
        context: member,
      },
    ]);
  });

  it("binds the approval to its answer", async () => {
    const { store, permdock } = agent((call) => call.context.batch);
    const first: Context = { user: memberUser, batch: "batch-1" };
    const asked = await permdock.decideOperation(
      "delete_post",
      { id: "p1" },
      first,
    );
    expect(asked.outcome).toBe("approval-required");
    const { items } = await store.list({ status: "pending" });
    const pending = defined(items[0]);
    expect(pending.fingerprint).toBe("batch-1");
    await store.resolve(pending.token, { status: "approved", by: approver });

    const moved = await permdock.decideOperation(
      "delete_post",
      { id: "p1" },
      { user: memberUser, batch: "batch-2" },
    );
    expect(moved.outcome).toBe("approval-required");
    expect((await store.get(pending.token))?.consumedAt).toBeUndefined();
    expect(
      (await permdock.decideOperation("delete_post", { id: "p1" }, first))
        .outcome,
    ).toBe("granted");
  });

  it("leaves the token as it is when it answers undefined", async () => {
    const plain = await agent().permdock.tokenFor(
      "delete_post",
      { id: "p1" },
      member,
    );
    const hooked = await agent(() => undefined).permdock.tokenFor(
      "delete_post",
      { id: "p1" },
      member,
    );
    expect(hooked).toBe(plain);
  });

  it.each([
    [
      "throws",
      () => {
        throw new Error("no fingerprint");
      },
    ],
    // SAFETY: a deliberately wrong answer, as untyped application code might give.
    ["answers something that is not a string", () => 7 as never],
    ["answers an empty string", () => ""],
  ])("denies the call when the hook %s", async (_case, hook) => {
    const { store, permdock } = agent(hook);
    const verdict = await permdock.decideOperation(
      "delete_post",
      { id: "p1" },
      member,
    );
    expect(verdict.outcome).toBe("denied");
    expect((await store.list({})).items).toStrictEqual([]);
  });
});
