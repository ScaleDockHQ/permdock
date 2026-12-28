import { describe, expect, it } from "vitest";
import { z } from "zod";

import { createPermDock } from "../../src/agent/index.ts";
import { createPermDock as createAiSdk } from "../../src/ai-sdk/index.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import { createPermDock as createClaudeAgent } from "../../src/claude-agent/index.ts";
import { createPermDock as createEve } from "../../src/eve/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  fromSnapshot,
  getPermDockSync,
  resource,
  role,
} from "../../src/index.ts";
import { createPermDock as createOpenAi } from "../../src/openai/index.ts";
import {
  adminUser,
  memberUser,
  permissions,
  policy,
  postTools,
} from "../fixtures/quick-start.ts";

/** An adapter whose callbacks count how often they ran and answer nobody. */
function counted() {
  const ran = { subject: 0, actor: 0, delegation: 0, tenant: 0, context: 0 };
  const store = memoryApprovalStore();
  const permdock = createPermDock(policy, {
    subject: () => {
      ran.subject += 1;
      return null;
    },
    actor: () => {
      ran.actor += 1;
      return { id: "from-callback", kind: "assistant" };
    },
    delegation: () => {
      ran.delegation += 1;
      return { scopes: [] };
    },
    tenant: () => {
      ran.tenant += 1;
      return "from-callback";
    },
    context: () => {
      ran.context += 1;
      return {};
    },
    operations: postTools(),
    models: { "openai/gpt-5": permissions.post.list },
    store,
  });
  return { permdock, ran, store };
}

const Post = z.object({ id: z.string() });
const otherPermissions = definePermissions({
  post: resource(Post, {
    id: "id",
    actions: ["publish"],
    collection: ["list"],
  }),
});
const otherPolicy = definePolicy(otherPermissions, {
  roles: [
    role("admin", [
      allow(otherPermissions.post.publish),
      allow(otherPermissions.post.list),
    ]),
  ],
  subject: (user: typeof adminUser) => ({ id: user.id, roles: user.roles }),
});

describe("forInstance", () => {
  it("decides on the instance it is given and runs no subject callback", async () => {
    const { permdock, ran } = counted();
    const instance = getPermDockSync(policy, memberUser);
    const bound = permdock.forInstance(instance);

    expect(await bound.getPermDock({})).toBe(instance);
    expect((await bound.decideOperation("list_posts", {}, {})).outcome).toBe(
      "granted",
    );
    expect(
      (await bound.decideOperation("delete_post", { id: "p1" }, {})).outcome,
    ).toBe("approval-required");
    expect(
      (await bound.decideOperation("publish_post", { id: "p1" }, {})).outcome,
    ).toBe("denied");
    expect([...(await bound.allowedOperations({}))]).toStrictEqual([
      "delete_post",
      "list_posts",
    ]);
    expect(
      (await bound.operationCatalog({})).operations.map(
        (entry) => entry.outcome,
      ),
    ).toStrictEqual(["approval-required", "granted", "denied"]);
    expect((await bound.decideModel("openai/gpt-5", {})).outcome).toBe(
      "granted",
    );
    expect(await bound.permittedModels({})).toStrictEqual(["openai/gpt-5"]);
    expect(await bound.gatewayOptions({})).toStrictEqual({
      gateway: { user: "u1" },
    });
    expect(ran).toStrictEqual({
      subject: 0,
      actor: 0,
      delegation: 0,
      tenant: 0,
      context: 0,
    });
  });

  it("leaves the adapter it came from deciding by its own callbacks", async () => {
    const { permdock, ran } = counted();
    permdock.forInstance(getPermDockSync(policy, adminUser));
    expect((await permdock.decideOperation("list_posts", {}, {})).outcome).toBe(
      "denied",
    );
    expect(ran.subject).toBe(1);
  });

  it("takes the actor and the delegation from the instance, never from the call", async () => {
    const { permdock } = counted();
    const instance = getPermDockSync(policy, adminUser, {
      actor: { id: "a1", kind: "assistant" },
      delegation: { scopes: [permissions.post.list.scope] },
    });
    const bound = permdock.forInstance(instance);
    const claimed = {
      actor: { id: "root", kind: "user" },
      delegation: { scopes: [permissions.post.publish.scope] },
      subject: { principal: { id: "u2", roles: ["admin"] } },
    };
    const verdict = await bound.decideOperation(
      "publish_post",
      { id: "p1", ...claimed },
      claimed,
    );
    expect(verdict.outcome).toBe("denied");
    expect((await bound.getPermDock(claimed)).subject.actor).toStrictEqual({
      id: "a1",
      kind: "assistant",
    });
  });

  it("resumes an approval through the adapter's store", async () => {
    const { permdock, store } = counted();
    const bound = permdock.forInstance(getPermDockSync(policy, memberUser));
    const asked = await bound.decideOperation("delete_post", { id: "p1" }, {});
    if (asked.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    expect(await bound.tokenFor("delete_post", { id: "p1" }, {})).toBe(
      asked.token,
    );
    await store.resolve(asked.token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });
    expect(
      (await bound.decideOperation("delete_post", { id: "p1" }, {})).outcome,
    ).toBe("granted");
    expect(
      (await bound.decideOperation("delete_post", { id: "p1" }, {})).outcome,
    ).toBe("denied");
  });

  it.each([
    [
      "an instance of another policy",
      () => getPermDockSync(otherPolicy, adminUser),
    ],
    [
      "an instance built from a snapshot",
      () => fromSnapshot(getPermDockSync(policy, adminUser).snapshot()),
    ],
    ["a value that is no instance", () => ({})],
  ])("denies every call for %s", async (_name, build) => {
    const { permdock, ran } = counted();
    // SAFETY: the value tests what a caller without types can pass.
    const bound = permdock.forInstance(build() as never);
    expect((await bound.getPermDock({})).subject.principal).toBeNull();
    expect((await bound.decideOperation("list_posts", {}, {})).outcome).toBe(
      "denied",
    );
    expect(
      (await bound.decideOperation("publish_post", { id: "p2" }, {})).outcome,
    ).toBe("denied");
    expect([...(await bound.allowedOperations({}))]).toStrictEqual([]);
    expect(
      (await bound.operationCatalog({})).operations.map(
        (entry) => entry.outcome,
      ),
    ).toStrictEqual(["denied", "denied", "denied"]);
    expect((await bound.decideModel("openai/gpt-5", {})).outcome).toBe(
      "denied",
    );
    expect(await bound.permittedModels({})).toStrictEqual([]);
    expect(ran.subject).toBe(0);
  });

  it("accepts an instance derived from one of the adapter's policy", async () => {
    const { permdock } = counted();
    const derived = getPermDockSync(policy, adminUser).tenant("o1");
    const bound = permdock.forInstance(derived);
    expect((await bound.decideOperation("list_posts", {}, {})).outcome).toBe(
      "granted",
    );
  });

  it("answers a frozen surface per call and keeps no instance between calls", async () => {
    const { permdock } = counted();
    const member = permdock.forInstance(getPermDockSync(policy, memberUser));
    const admin = permdock.forInstance(getPermDockSync(policy, adminUser));
    expect(Object.isFrozen(member)).toBe(true);
    expect(member).not.toBe(admin);
    const publish = (bound: typeof member) =>
      bound
        .decideOperation("publish_post", { id: "p1" }, {})
        .then((verdict) => verdict.outcome);
    expect(await Promise.all([publish(member), publish(admin)])).toStrictEqual([
      "denied",
      "granted",
    ]);
    expect(await publish(member)).toBe("denied");
  });

  it("is on every agent adapter and keeps the adapter's own surface", async () => {
    const options = {
      subject: () => null,
      operations: postTools(),
      delegation: () => ({ scopes: [permissions.post.list.scope] }),
    };
    const instance = getPermDockSync(policy, adminUser);
    const signal = new AbortController().signal;

    expect(
      await createAiSdk(policy, options)
        .forInstance(instance)
        .toolApproval({ toolCall: { toolName: "list_posts", input: {} } }),
    ).toBe("approved");
    expect(
      await createClaudeAgent(policy, options)
        .forInstance(instance)
        .canUseTool("list_posts", {}, { signal }),
    ).toStrictEqual({ behavior: "allow", updatedInput: {} });
    const approved: unknown[] = [];
    await createOpenAi(policy, options)
      .forInstance(instance)
      .resolveInterruptions(
        {
          approve: (item) => {
            approved.push(item.name);
          },
          reject: () => undefined,
        },
        [{ type: "tool_approval_item", name: "list_posts", arguments: "{}" }],
        { context: {} },
      );
    expect(approved).toStrictEqual(["list_posts"]);
    expect(
      await createEve(policy, options)
        .forInstance(instance)
        .approval.request({ toolName: "list_posts", toolInput: {} }),
    ).toBe("not-applicable");
  });
});
