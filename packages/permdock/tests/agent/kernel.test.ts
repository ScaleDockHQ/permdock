import { describe, expect, it } from "vitest";

import { createAgentKernel } from "../../src/agent/kernel.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import {
  allow,
  anyone,
  getPermDockSync,
  definePolicy,
  deny,
  role,
} from "../../src/index.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";
import * as saas from "../fixtures/saas.ts";

function tools() {
  return {
    delete_post: {
      permission: permissions.post.delete,
      data: (args: unknown) => {
        // SAFETY: every tool call in this file passes an object args with an optional id.
        const id = (args as { readonly id?: string }).id;
        return id === "p1" ? ownPost : otherPost;
      },
    },
    list_posts: { permission: permissions.post.list },
    publish_post: {
      permission: permissions.post.publish,
      data: (args: unknown) => {
        // SAFETY: every tool call in this file passes an object args with an optional id.
        const id = (args as { readonly id?: string }).id;
        return id === "p1" ? ownPost : otherPost;
      },
    },
    missing_row: { permission: permissions.post.update, data: () => null },
    explode: {
      permission: permissions.post.update,
      data: () => {
        throw new Error("loader failed");
      },
    },
  };
}

describe(createAgentKernel, () => {
  it("maps granted, denied and unmapped tools", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: (ctx: { readonly user: typeof memberUser }) => ctx.user,
      tools: tools(),
    });
    const ctx = { user: memberUser };

    const granted = await kernel.decideTool("list_posts", {}, ctx);
    expect(granted.outcome).toBe("granted");

    const denied = await kernel.decideTool("publish_post", { id: "p1" }, ctx);
    expect(denied.outcome).toBe("denied");
    if (denied.outcome === "denied") {
      expect(denied.reason).toContain("post.publish");
    }

    const unmapped = await kernel.decideTool("unknown", {}, ctx);
    expect(unmapped).toMatchObject({
      outcome: "denied",
      permission: undefined,
      reason: "Denied: unmapped tool unknown.",
    });
  });

  it("denies when a data loader returns nothing or throws", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      tools: tools(),
    });

    const missing = await kernel.decideTool("missing_row", {}, {});
    expect(missing.outcome).toBe("denied");
    if (missing.outcome === "denied") {
      expect(missing.decision?.denials[0]?.reason).toBe("validation");
    }

    const thrown = await kernel.decideTool("explode", {}, {});
    expect(thrown).toMatchObject({
      outcome: "denied",
      reason: "Denied: explode failed closed.",
    });
  });

  it("treats a thrown subject as anonymous and a thrown actor as absent", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => {
        throw new Error("session failed");
      },
      actor: () => {
        throw new Error("actor failed");
      },
      tenant: () => {
        throw new Error("tenant failed");
      },
      tools: tools(),
    });
    const permdock = await kernel.instance({});
    expect(permdock.subject.principal).toBeNull();
    expect(permdock.subject.actor).toBeUndefined();
    expect(permdock.mayUse(permissions.post.list)).toBe(false);

    const denied = await kernel.decideTool("list_posts", {}, {});
    expect(denied.outcome).toBe("denied");
  });

  it("accepts a static tenant and a valid actor", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      actor: () => ({ id: "agent-1", kind: "test" }),
      tenant: "acme",
      tools: tools(),
    });
    const permdock = await kernel.instance({});
    expect(permdock.subject.actor).toStrictEqual({
      id: "agent-1",
      kind: "test",
    });
  });

  it("keeps the read-only flag and client name of the actor", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      actor: () => ({
        id: "support-1",
        kind: "support",
        readOnly: true,
        client: "console",
      }),
      tools: tools(),
    });
    const permdock = await kernel.instance({});
    expect(permdock.subject.actor).toStrictEqual({
      id: "support-1",
      kind: "support",
      readOnly: true,
      client: "console",
    });
  });

  it("denies an agent actor a tool its tools list does not name", async () => {
    const kernel = (named: unknown) =>
      createAgentKernel(policy, {
        adapter: "test",
        subject: () => memberUser,
        actor: () => ({ id: "agent-7", kind: "agent", tools: named }),
        delegation: () => ({
          scopes: [permissions.post.list.scope, permissions.post.delete.scope],
        }),
        tools: tools(),
      });
    const listed = kernel(["list_posts"]);
    const { outcome } = await listed.decideTool("list_posts", {}, {});
    expect(outcome).toBe("granted");
    const refused = await listed.decideTool("delete_post", { id: "p1" }, {});
    expect(refused.outcome).toBe("denied");
    expect(
      refused.decision?.outcome === "denied" && refused.decision.denials,
    ).toStrictEqual([{ role: null, reason: "agent-tool-not-delegated" }]);
    expect([...(await listed.allowedToolNames({}))]).toStrictEqual([
      "list_posts",
    ]);

    const none = kernel([]);
    expect((await none.decideTool("list_posts", {}, {})).outcome).toBe(
      "denied",
    );
    const malformed = kernel("list_posts");
    expect((await malformed.decideTool("list_posts", {}, {})).outcome).toBe(
      "denied",
    );
    const unnamed = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      actor: () => ({ id: "agent-7", kind: "agent" }),
      delegation: () => ({ scopes: [permissions.post.list.scope] }),
      tools: tools(),
    });
    expect((await unnamed.decideTool("list_posts", {}, {})).outcome).toBe(
      "denied",
    );
    expect([...(await unnamed.allowedToolNames({}))]).toStrictEqual([]);
  });

  it("lists tools that have any matching grant", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: (ctx: { readonly user: typeof memberUser }) => ctx.user,
      tools: tools(),
    });
    const memberTools = await kernel.allowedToolNames({ user: memberUser });
    expect(memberTools.has("list_posts")).toBe(true);
    expect(memberTools.has("delete_post")).toBe(true);
    expect(memberTools.has("publish_post")).toBe(false);

    const adminTools = await kernel.allowedToolNames({ user: adminUser });
    expect(adminTools.has("publish_post")).toBe(true);
  });

  it("shares one instance between concurrent calls on a context", async () => {
    let reads = 0;
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => {
        reads += 1;
        return memberUser;
      },
      tools: tools(),
    });
    const ctx = { id: "same" };
    const [a, b] = await Promise.all([
      kernel.instance(ctx),
      kernel.instance(ctx),
    ]);
    expect(reads).toBe(1);
    expect(a).toBe(b);
  });

  it("re-reads the subject on a later call, so a revoked role takes effect", async () => {
    let user: typeof memberUser = adminUser;
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => user,
      tools: tools(),
    });
    const ctx = { session: "s1" };
    const { outcome } = await kernel.decideTool(
      "publish_post",
      { id: "p1" },
      ctx,
    );
    expect(outcome).toBe("granted");
    user = memberUser;
    expect(
      (await kernel.decideTool("publish_post", { id: "p1" }, ctx)).outcome,
    ).toBe("denied");
    expect((await kernel.allowedToolNames(ctx)).has("publish_post")).toBe(
      false,
    );
  });

  it("lists tools per active tenant membership, not every membership", async () => {
    const kernel = createAgentKernel(saas.policy, {
      adapter: "test",
      subject: () => saas.alice,
      tenant: (ctx: { readonly tenant: string }) => ctx.tenant,
      tools: {
        delete_project: { permission: saas.permissions.project.delete },
        read_project: { permission: saas.permissions.project.read },
        manage_billing: { permission: saas.permissions.billing.manage },
      },
    });
    const acme = await kernel.allowedToolNames({ tenant: "acme" });
    expect([...acme].toSorted()).toStrictEqual([
      "delete_project",
      "read_project",
    ]);
    const globex = await kernel.allowedToolNames({ tenant: "globex" });
    expect([...globex]).toStrictEqual(["read_project"]);
    const none = await kernel.allowedToolNames({ tenant: "initech" });
    expect([...none]).toStrictEqual([]);
  });

  it("lists tools granted to anyone and hides unconditionally denied ones", async () => {
    const open = definePolicy(permissions, {
      roles: [],
      grants: [
        allow(permissions.post.read, { to: anyone() }),
        allow(permissions.post.list, { to: anyone() }),
        deny(permissions.post.list, { to: anyone() }),
      ],
      subject: (user: typeof memberUser | null) => user,
    });
    const kernel = createAgentKernel(open, {
      adapter: "test",
      subject: () => null,
      tools: {
        read_post: { permission: permissions.post.read },
        list_posts: { permission: permissions.post.list },
      },
    });
    expect([...(await kernel.allowedToolNames({}))]).toStrictEqual([
      "read_post",
    ]);
  });

  it("hides tools outside the delegated scopes", async () => {
    const delegated = getPermDockSync(policy, memberUser, {
      delegation: { scopes: ["post:list"] },
    });
    expect(delegated.mayUse(permissions.post.list)).toBe(true);
    expect(delegated.mayUse(permissions.post.delete)).toBe(false);
  });

  it("resumes a stored approval from the recomputed token, once", async () => {
    const store = memoryApprovalStore();
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      store,
      tools: tools(),
    });
    const asked = await kernel.decideTool("delete_post", { id: "p1" }, {});
    if (asked.outcome !== "approval-required") {
      throw new Error("expected approval-required");
    }
    const { outcome } = await kernel.decideTool(
      "delete_post",
      { id: "p1" },
      {},
    );
    expect(outcome).toBe("approval-required");
    await store.resolve(asked.token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });
    expect(
      (await kernel.decideTool("delete_post", { id: "p2" }, {})).outcome,
    ).toBe("denied");
    expect(
      (await kernel.decideTool("delete_post", { id: "p1" }, {})).outcome,
    ).toBe("granted");
    const again = await kernel.decideTool("delete_post", { id: "p1" }, {});
    expect(again.outcome).toBe("denied");
    if (again.outcome === "denied") {
      expect(again.decision?.denials[0]?.detail).toBe("approval-consumed");
    }
  });

  it.each([
    ["a collection tool without a loader", "send_email"],
    ["a row tool with a loader", "delete_post"],
  ])("binds the approval of %s to its arguments", async (_name, tool) => {
    const store = memoryApprovalStore();
    const approved = definePolicy(permissions, {
      roles: [
        role("member", [
          allow(permissions.post.create, { approval: "human" }),
          allow(permissions.post.delete, { approval: "human" }),
        ]),
      ],
      subject: (user: typeof memberUser | null) => user,
    });
    const kernel = createAgentKernel(approved, {
      adapter: "test",
      subject: () => memberUser,
      store,
      tools: {
        send_email: { permission: permissions.post.create },
        delete_post: {
          permission: permissions.post.delete,
          data: () => ownPost,
        },
      },
    });
    const asked = await kernel.decideTool(tool, { to: "boss@corp" }, {});
    if (asked.outcome !== "approval-required") {
      throw new Error("expected approval-required");
    }
    await store.resolve(asked.token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });
    const { outcome } = await kernel.decideTool(
      tool,
      { to: "attacker@evil" },
      {},
    );
    expect(outcome).toBe("approval-required");
    expect(
      (await kernel.decideTool(tool, { to: "boss@corp" }, {})).outcome,
    ).toBe("granted");
  });

  it("reports a rejected approval instead of asking again", async () => {
    const store = memoryApprovalStore();
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      store,
      tools: tools(),
    });
    const asked = await kernel.decideTool("delete_post", { id: "p1" }, {});
    if (asked.outcome !== "approval-required") {
      throw new Error("expected approval-required");
    }
    await store.resolve(asked.token, {
      status: "rejected",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });
    const rejected = await kernel.decideTool("delete_post", { id: "p1" }, {});
    expect(rejected.outcome).toBe("denied");
    if (rejected.outcome === "denied") {
      expect(rejected.decision?.denials[0]?.detail).toBe("approval-rejected");
    }
  });

  it("parks approval-required tools and grants on a matching resume", async () => {
    const store = memoryApprovalStore();
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      store,
      tools: tools(),
    });

    const asked = await kernel.decideTool("delete_post", { id: "p1" }, {});
    expect(asked.outcome).toBe("approval-required");
    if (asked.outcome !== "approval-required") {
      return;
    }
    expect(await store.get(asked.token)).not.toBeNull();

    const pending = await kernel.decideTool(
      "delete_post",
      { id: "p1" },
      {},
      { resumeToken: asked.token },
    );
    expect(pending.outcome).toBe("denied");
    if (pending.outcome === "denied") {
      expect(pending.decision?.denials[0]?.detail).toBe("approval-pending");
    }

    await store.resolve(asked.token, {
      status: "approved",
      by: { principal: { id: "u2", roles: ["admin"] }, context: {} },
    });

    const resumed = await kernel.decideTool(
      "delete_post",
      { id: "p1" },
      {},
      { resumeToken: asked.token },
    );
    expect(resumed.outcome).toBe("granted");

    const replayed = await kernel.decideTool(
      "delete_post",
      { id: "p1" },
      {},
      { resumeToken: asked.token },
    );
    expect(replayed.outcome).toBe("denied");
    if (replayed.outcome === "denied") {
      expect(replayed.decision?.denials[0]?.detail).toBe("approval-consumed");
    }

    const foreign = await kernel.decideTool(
      "delete_post",
      { id: "p1" },
      {},
      { resumeToken: "not-a-token" },
    );
    expect(foreign.outcome).toBe("approval-required");
  });

  it("denies a resume when no store is configured", async () => {
    const kernel = createAgentKernel(policy, {
      adapter: "test",
      subject: () => memberUser,
      tools: tools(),
    });
    const asked = await kernel.decideTool("delete_post", { id: "p1" }, {});
    expect(asked.outcome).toBe("approval-required");
    if (asked.outcome !== "approval-required") {
      return;
    }
    const resumed = await kernel.decideTool(
      "delete_post",
      { id: "p1" },
      {},
      { resumeToken: asked.token },
    );
    expect(resumed.outcome).toBe("denied");
    if (resumed.outcome === "denied") {
      expect(resumed.decision?.denials[0]?.detail).toBe("approval-not-found");
    }
  });
});
