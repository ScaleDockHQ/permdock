import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { DecisionEvent, PermDockWrap } from "../../src/index.ts";

import { createPermDock } from "../../src/agent/index.ts";
import { createPermDock as createAiSdk } from "../../src/ai-sdk/index.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import { createPermDock as createClaudeAgent } from "../../src/claude-agent/index.ts";
import { createPermDock as createEve } from "../../src/eve/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  limits,
  memoryLimitStore,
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

type Context = {
  readonly user: typeof memberUser | null;
  readonly agent?: {
    readonly id: string;
    readonly kind: string;
    readonly tools?: readonly string[];
  };
  readonly scopes?: readonly string[];
};

function agent(extra: { readonly wrap?: PermDockWrap } = {}) {
  const store = memoryApprovalStore();
  const permdock = createPermDock(policy, {
    subject: (context: Context) => context.user,
    actor: (context) => context.agent,
    delegation: (context) =>
      context.scopes === undefined ? undefined : { scopes: context.scopes },
    operations: postTools(),
    store,
    ...extra,
  });
  return { permdock, store };
}

function rows(catalog: {
  readonly operations: readonly {
    readonly name: string;
    readonly outcome: string;
    readonly reason?: string;
  }[];
}): readonly unknown[] {
  return catalog.operations.map((entry) => [
    entry.name,
    entry.outcome,
    entry.reason,
  ]);
}

describe("operationCatalog", () => {
  it("answers every operation in map order with a verdict and a reason", async () => {
    const { permdock } = agent();
    const catalog = await permdock.operationCatalog({ user: memberUser });
    expect(rows(catalog)).toStrictEqual([
      ["delete_post", "approval-required", "approval"],
      ["list_posts", "granted", undefined],
      ["publish_post", "denied", "no-grant"],
    ]);
    expect(catalog.operations.map((entry) => entry.permission)).toStrictEqual([
      permissions.post.delete,
      permissions.post.list,
      permissions.post.publish,
    ]);
    expect(Object.isFrozen(catalog)).toBe(true);
    expect(Object.isFrozen(catalog.operations)).toBe(true);
  });

  it("answers granted when one grant that reaches the operation asks for no approval", async () => {
    const { permdock } = agent();
    expect(
      rows(await permdock.operationCatalog({ user: adminUser })),
    ).toStrictEqual([
      ["delete_post", "granted", undefined],
      ["list_posts", "granted", undefined],
      ["publish_post", "granted", undefined],
    ]);
  });

  it("denies what the delegation or the agent's tool list leaves out, and everything for no subject", async () => {
    const { permdock } = agent();
    expect(
      rows(
        await permdock.operationCatalog({
          user: adminUser,
          agent: { id: "a1", kind: "assistant" },
          scopes: [permissions.post.list.scope],
        }),
      ),
    ).toStrictEqual([
      ["delete_post", "denied", "not-delegated"],
      ["list_posts", "granted", undefined],
      ["publish_post", "denied", "not-delegated"],
    ]);
    expect(
      rows(
        await permdock.operationCatalog({
          user: adminUser,
          agent: { id: "a1", kind: "agent", tools: ["publish_post"] },
          scopes: [permissions.post.list.scope, permissions.post.publish.scope],
        }),
      ),
    ).toStrictEqual([
      ["delete_post", "denied", "agent-tool-not-delegated"],
      ["list_posts", "denied", "agent-tool-not-delegated"],
      ["publish_post", "granted", undefined],
    ]);
    expect(rows(await permdock.operationCatalog({ user: null }))).toStrictEqual(
      [
        ["delete_post", "denied", "no-grant"],
        ["list_posts", "denied", "no-grant"],
        ["publish_post", "denied", "no-grant"],
      ],
    );
  });

  it("denies every operation when the subject cannot be built", async () => {
    const permdock = createPermDock(policy, {
      subject: () => {
        throw new Error("session store is down");
      },
      operations: postTools(),
    });
    const catalog = await permdock.operationCatalog({});
    expect(catalog.operations.map((entry) => entry.outcome)).toStrictEqual([
      "denied",
      "denied",
      "denied",
    ]);
    expect(catalog.fingerprint).toMatch(/^sha-256:/u);
  });

  it("keeps one fingerprint while the verdicts and the subject stay the same", async () => {
    const { permdock } = agent();
    const first = await permdock.operationCatalog({ user: memberUser });
    const again = await permdock.operationCatalog({ user: { ...memberUser } });
    const admin = await permdock.operationCatalog({ user: adminUser });
    const delegated = await permdock.operationCatalog({
      user: memberUser,
      agent: { id: "a1", kind: "assistant" },
      scopes: [permissions.post.list.scope, permissions.post.delete.scope],
    });
    const otherAgent = await permdock.operationCatalog({
      user: memberUser,
      agent: { id: "a2", kind: "assistant" },
      scopes: [permissions.post.list.scope, permissions.post.delete.scope],
    });
    expect(first.fingerprint).toMatch(/^sha-256:/u);
    expect(again.fingerprint).toBe(first.fingerprint);
    expect(
      new Set([
        first.fingerprint,
        admin.fingerprint,
        delegated.fingerprint,
        otherAgent.fingerprint,
      ]).size,
    ).toBe(4);
  });

  it("changes the fingerprint with the order of the operations", async () => {
    const reversed = createPermDock(policy, {
      subject: (context: Context) => context.user,
      operations: Object.fromEntries(Object.entries(postTools()).toReversed()),
    });
    const { permdock } = agent();
    const context = { user: memberUser };
    expect((await reversed.operationCatalog(context)).fingerprint).not.toBe(
      (await permdock.operationCatalog(context)).fingerprint,
    );
  });

  it("opens no approval request, loads no row and emits no decision event", async () => {
    const events: DecisionEvent[] = [];
    let loads = 0;
    const store = memoryApprovalStore();
    const permdock = createPermDock(policy, {
      subject: (context: Context) => context.user,
      operations: {
        delete_post: {
          permission: permissions.post.delete,
          data: () => {
            loads += 1;
            return undefined;
          },
        },
      },
      store,
      wrap: (instance) => {
        instance.on("decision", (event) => {
          // SAFETY: the "decision" channel carries decision events only.
          events.push(event as DecisionEvent);
        });
        return instance;
      },
    });
    const catalog = await permdock.operationCatalog({ user: memberUser });
    expect(rows(catalog)).toStrictEqual([
      ["delete_post", "approval-required", "approval"],
    ]);
    expect(loads).toBe(0);
    expect(events).toStrictEqual([]);
    expect((await store.list({})).items).toStrictEqual([]);
  });

  it("consumes no limit", async () => {
    const Report = z.object({ id: z.string() });
    const tree = definePermissions({
      report: resource(Report, { collection: ["export"] }),
    });
    const limited = definePolicy(tree, {
      roles: [
        role("analyst", [
          allow(tree.report.export, { limit: { count: 1, per: 3600 } }),
        ]),
      ],
      subject: (user: { readonly id: string }) => ({
        id: user.id,
        roles: ["analyst"],
      }),
    });
    const permdock = createPermDock(limited, {
      subject: (context: { readonly id: string }) => context,
      operations: { export_report: { permission: tree.report.export } },
      limits: limits(memoryLimitStore()),
    });
    const context = { id: "u1" };
    await permdock.operationCatalog(context);
    await permdock.operationCatalog(context);
    expect(
      (await permdock.decideOperation("export_report", {}, context)).outcome,
    ).toBe("granted");
    expect(
      (await permdock.decideOperation("export_report", {}, context)).outcome,
    ).toBe("denied");
  });

  it("answers approval-required where an approval policy matches the operation's meta", async () => {
    const guarded = definePolicy(permissions, {
      roles: policy.roles,
      subject: (user: typeof adminUser) => policy.subject(user),
      approvalPolicies: [{ risk: { min: "high" }, approval: "human" }],
    });
    const permdock = createPermDock(guarded, {
      subject: (context: Context) => context.user,
      operations: {
        list_posts: {
          permission: permissions.post.list,
          meta: { risk: "low" },
        },
        publish_post: {
          permission: permissions.post.publish,
          meta: { risk: "critical" },
        },
      },
    });
    expect(
      rows(await permdock.operationCatalog({ user: adminUser })),
    ).toStrictEqual([
      ["list_posts", "granted", undefined],
      ["publish_post", "approval-required", "approval"],
    ]);
  });

  it("is on every agent adapter", async () => {
    const options = {
      subject: () => memberUser,
      operations: postTools(),
      // eve always runs under an agent actor, which needs a delegation.
      delegation: () => ({
        scopes: [permissions.post.list.scope, permissions.post.delete.scope],
      }),
    };
    const catalogs = await Promise.all([
      createAiSdk(policy, options).operationCatalog({}),
      createClaudeAgent(policy, options).operationCatalog({
        toolName: "list_posts",
      }),
      createOpenAi(policy, options).operationCatalog({}),
      createEve(policy, options).operationCatalog({}),
    ]);
    expect(catalogs.map(rows)).toStrictEqual(
      catalogs.map(() => [
        ["delete_post", "approval-required", "approval"],
        ["list_posts", "granted", undefined],
        ["publish_post", "denied", "no-grant"],
      ]),
    );
  });
});
