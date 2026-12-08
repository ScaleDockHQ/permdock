import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import type { Decision } from "../../src/core/decision.ts";
import type { Operation } from "../../src/core/operations.ts";
import type { Subject } from "../../src/core/subject.ts";

import { memoryApprovalPolicySource } from "../../src/core/approval-policies.ts";
import { decidePlan } from "../../src/core/decide-plan.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { limits, memoryLimitStore } from "../../src/core/limits.ts";
import { defineOperations } from "../../src/core/operations.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { fromSnapshot } from "../../src/index.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const byId = (input: { readonly id: string }) => {
  if (typeof input.id !== "string") {
    throw new TypeError("id must be a string");
  }
  if (input.id === "missing") {
    return null;
  }
  return input.id === "p1" ? ownPost : otherPost;
};

const operations = defineOperations(permissions, {
  list_posts: { permission: permissions.post.list },
  update_post: {
    permission: permissions.post.update,
    data: byId,
    meta: { risk: "high", tags: ["content"] },
  },
  delete_post: { permission: permissions.post.delete, data: byId },
  publish_post: { permission: permissions.post.publish, data: byId },
});

function outcomes(plan: {
  readonly steps: readonly { readonly decision: Decision }[];
}): readonly Decision["outcome"][] {
  return plan.steps.map((step) => step.decision.outcome);
}

function reasons(decision: Decision | undefined): readonly string[] {
  return decision?.outcome === "denied"
    ? decision.denials.map((denial) => denial.reason)
    : [];
}

describe(decidePlan, () => {
  it("answers one decision per call and the worst outcome overall", async () => {
    const permdock = getPermDockSync(policy, memberUser);
    const plan = await decidePlan(permdock, operations, [
      { operation: "list_posts" },
      { operation: "update_post", input: { id: "p1" } },
    ]);
    expect(plan.outcome).toBe("granted");
    expect(plan.steps).toMatchObject([
      {
        operation: "list_posts",
        permission: permissions.post.list,
        decision: { outcome: "granted" },
      },
      {
        operation: "update_post",
        permission: permissions.post.update,
        decision: { outcome: "granted" },
      },
    ]);
    expect(Object.isFrozen(plan)).toBe(true);
    expect(Object.isFrozen(plan.steps)).toBe(true);

    const parked = await decidePlan(permdock, operations, [
      { operation: "list_posts" },
      { operation: "delete_post", input: { id: "p1" } },
    ]);
    expect(parked.outcome).toBe("approval-required");
    expect(outcomes(parked)).toStrictEqual(["granted", "approval-required"]);
  });

  it("denies the plan when one step is denied and still decides the others", async () => {
    const plan = await decidePlan(
      getPermDockSync(policy, memberUser),
      operations,
      [
        { operation: "delete_post", input: { id: "p1" } },
        { operation: "publish_post", input: { id: "p1" } },
        { operation: "update_post", input: { id: "p2" } },
        { operation: "list_posts" },
      ],
    );
    expect(plan.outcome).toBe("denied");
    expect(outcomes(plan)).toStrictEqual([
      "approval-required",
      "denied",
      "denied",
      "granted",
    ]);
    expect(reasons(plan.steps[1]?.decision)).toStrictEqual(["no-grant"]);
    expect(reasons(plan.steps[2]?.decision)).toStrictEqual(["condition"]);
  });

  it("grants a plan with no calls", async () => {
    expect(
      await decidePlan(getPermDockSync(policy, memberUser), operations, []),
    ).toStrictEqual({ outcome: "granted", steps: [] });
  });

  it.each(["archive_post", "__proto__", "constructor", "toString", ""])(
    "denies a call that names no operation (%j)",
    async (name) => {
      const plan = await decidePlan(
        getPermDockSync(policy, adminUser),
        operations,
        [{ operation: name, input: { id: "p1" } }, { operation: "list_posts" }],
      );
      expect(plan.outcome).toBe("denied");
      expect(plan.steps[0]).toStrictEqual({
        operation: name,
        decision: {
          outcome: "denied",
          denials: [{ role: null, reason: "undocumented" }],
          alternatives: [],
        },
      });
      expect(plan.steps[1]?.decision.outcome).toBe("granted");
    },
  );

  it("denies a call whose input the loader refuses or finds no row for", async () => {
    const plan = await decidePlan(
      getPermDockSync(policy, adminUser),
      operations,
      [
        { operation: "update_post", input: { id: 7 } },
        { operation: "update_post" },
        { operation: "update_post", input: { id: "missing" } },
        { operation: "update_post", input: { id: "p1" } },
      ],
    );
    expect(outcomes(plan)).toStrictEqual([
      "denied",
      "denied",
      "denied",
      "granted",
    ]);
    for (const step of plan.steps.slice(0, 3)) {
      expect(reasons(step.decision)).toStrictEqual(["validation"]);
    }
  });

  it("validates a row the loader passes through from the call", async () => {
    const echo = defineOperations(permissions, {
      update_post: {
        permission: permissions.post.update,
        data: (input: unknown) => input,
      },
    });
    const plan = await decidePlan(getPermDockSync(policy, adminUser), echo, [
      { operation: "update_post", input: { id: 7, authorId: "u2" } },
      { operation: "update_post", input: ownPost },
    ]);
    expect(outcomes(plan)).toStrictEqual(["denied", "granted"]);
    expect(reasons(plan.steps[0]?.decision)).toStrictEqual(["validation"]);
  });

  it("awaits an asynchronous loader", async () => {
    const slow = defineOperations(permissions, {
      update_post: {
        permission: permissions.post.update,
        data: async (input: { readonly id: string }) => {
          await Promise.resolve();
          return byId(input);
        },
      },
    });
    const plan = await decidePlan(getPermDockSync(policy, memberUser), slow, [
      { operation: "update_post", input: { id: "p1" } },
      { operation: "update_post", input: { id: "p2" } },
      { operation: "update_post", input: { id: 7 } },
    ]);
    expect(outcomes(plan)).toStrictEqual(["granted", "denied", "denied"]);
  });

  it("asks for the approval a policy that matches the operation's meta adds", async () => {
    const permdock = getPermDockSync(policy, adminUser, {
      approvalPolicies: memoryApprovalPolicySource([
        { tags: ["content"], approval: "human" },
      ]),
    });
    const plan = await decidePlan(permdock, operations, [
      { operation: "update_post", input: { id: "p1" } },
      { operation: "publish_post", input: { id: "p1" } },
    ]);
    expect(plan.outcome).toBe("approval-required");
    expect(outcomes(plan)).toStrictEqual(["approval-required", "granted"]);
  });

  it("applies an untrusted approval policy only to a plan decided with untrusted: true", async () => {
    const permdock = getPermDockSync(policy, adminUser, {
      approvalPolicies: memoryApprovalPolicySource([
        { tags: ["content"], untrusted: true, approval: "human" },
      ]),
    });
    const calls = [
      { operation: "update_post", input: { id: "p1" } },
      { operation: "publish_post", input: { id: "p1" } },
    ];
    expect(
      outcomes(await decidePlan(permdock, operations, calls)),
    ).toStrictEqual(["granted", "granted"]);
    const plan = await decidePlan(permdock, operations, calls, {
      untrusted: true,
    });
    expect(plan.outcome).toBe("approval-required");
    expect(outcomes(plan)).toStrictEqual(["approval-required", "granted"]);
    for (const untrusted of [false, "true", 1, undefined]) {
      const trusted = await decidePlan(permdock, operations, calls, {
        // SAFETY: stands for an option read from untyped run state.
        untrusted: untrusted as boolean,
      });
      expect(outcomes(trusted)).toStrictEqual(["granted", "granted"]);
    }
  });

  it("denies an operation an agent actor was not handed", async () => {
    const subject: Subject = {
      principal: { id: "u2", orgId: "o1", roles: ["admin"] },
      context: {},
      actor: { id: "agent-1", kind: "agent", tools: ["list_posts"] },
      delegation: { scopes: ["post:list", "post:update"] },
    };
    const plan = await decidePlan(
      getPermDockSync(policy, subject),
      operations,
      [
        { operation: "list_posts" },
        { operation: "update_post", input: { id: "p1" } },
      ],
    );
    expect(outcomes(plan)).toStrictEqual(["granted", "denied"]);
    expect(reasons(plan.steps[1]?.decision)).toStrictEqual([
      "agent-tool-not-delegated",
    ]);
  });

  it("consumes no limit and emits one simulate event, never a decision", async () => {
    const Report = z.object({ id: z.string() });
    const reports = definePermissions({
      report: resource(Report, { id: "id", actions: ["export"] }),
    });
    const limited = definePolicy(reports, {
      roles: [
        role("member", [
          allow(reports.report.export, { limit: { count: 1, per: 3600 } }),
        ]),
      ],
      subject: (user: { readonly id: string; readonly roles: string[] }) =>
        user,
    });
    const permdock = getPermDockSync(
      limited,
      { id: "u1", roles: ["member"] },
      { limits: limits(memoryLimitStore()) },
    );
    const exports = defineOperations(reports, {
      export_report: {
        permission: reports.report.export,
        data: (input: { readonly id: string }) => ({ id: input.id }),
      },
    });
    const decisions = vi.fn<(event: unknown) => void>();
    permdock.on("decision", decisions);
    const plan = await decidePlan(permdock, exports, [
      { operation: "export_report", input: { id: "r1" } },
      { operation: "export_report", input: { id: "r2" } },
      { operation: "export_report", input: { id: "r3" } },
    ]);
    expect(outcomes(plan)).toStrictEqual(["granted", "granted", "granted"]);
    expect(decisions).toHaveBeenCalledTimes(1);
    expect(decisions.mock.calls[0]?.[0]).toMatchObject({ call: "simulate" });
    expect(permdock.decide(reports.report.export, { id: "r1" }).outcome).toBe(
      "granted",
    );
    expect(permdock.decide(reports.report.export, { id: "r1" }).outcome).toBe(
      "denied",
    );
  });

  it("decides on an instance built from a snapshot", async () => {
    const client = fromSnapshot(getPermDockSync(policy, memberUser).snapshot());
    const plan = await decidePlan(client, operations, [
      { operation: "list_posts" },
      { operation: "publish_post", input: { id: "p1" } },
    ]);
    expect(outcomes(plan)).toStrictEqual(["granted", "denied"]);
  });

  it("denies every step when the operations map is not one", async () => {
    const permdock = getPermDockSync(policy, adminUser);
    for (const map of [null, undefined, "operations", []]) {
      const plan = await decidePlan(
        permdock,
        // SAFETY: what a JavaScript caller can pass in place of the map.
        map as unknown as Readonly<Record<string, Operation>>,
        [{ operation: "list_posts" }],
      );
      expect(plan.outcome).toBe("denied");
    }
    const plan = await decidePlan(
      permdock,
      operations,
      // SAFETY: what a JavaScript caller, or a model's plan, can pass in place of the calls.
      [null, "list_posts", {}, { operation: 7 }] as unknown as readonly {
        readonly operation: string;
      }[],
    );
    expect(outcomes(plan)).toStrictEqual([
      "denied",
      "denied",
      "denied",
      "denied",
    ]);
  });
});
