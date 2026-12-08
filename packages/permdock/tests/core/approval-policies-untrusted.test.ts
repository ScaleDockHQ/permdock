import { describe, expect, it } from "vitest";

import type { ApprovalPolicy } from "../../src/core/approval-policies.ts";
import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  memoryApprovalPolicySource,
  validateApprovalPolicy,
} from "../../src/core/approval-policies.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { memoryDecisionSink } from "../../src/core/sink.ts";
import { permissions, policy, rows } from "../fixtures/expenses.ts";

const [, small] = rows.expense;

const alice: Subject = {
  principal: {
    id: "alice",
    tenant: "o1",
    memberships: [{ scope: "tenant", id: "o1", roles: ["member"] }],
  },
  context: {},
};

const agent: Subject = {
  ...alice,
  actor: { id: "bot", kind: "agent" },
  delegation: { scopes: [permissions.expense.read.scope] },
};

const afterOutsideContent: ApprovalPolicy = {
  permission: "expense.read",
  untrusted: true,
  approval: "human",
};

function instance(
  entries: readonly ApprovalPolicy[],
  subject: Subject = alice,
  options: Parameters<typeof getPermDockSync>[2] = {},
) {
  return getPermDockSync(policy, subject, {
    ...options,
    approvalPolicies: memoryApprovalPolicySource(entries),
  });
}

describe("ApprovalPolicySource untrusted matching", () => {
  it("adds its stage only to a call made with untrusted: true", () => {
    const permdock = instance([afterOutsideContent]);
    expect(permdock.decide(permissions.expense.read, small).outcome).toBe(
      "granted",
    );
    expect(
      permdock.decide(permissions.expense.read, small, { untrusted: false })
        .outcome,
    ).toBe("granted");
    expect(
      permdock.decide(permissions.expense.read, small, { untrusted: true })
        .outcome,
    ).toBe("approval-required");
  });

  it("reaches can() with and without a listener", () => {
    const quiet = instance([afterOutsideContent]);
    expect(quiet.can(permissions.expense.read, small)).toBe(true);
    expect(
      quiet.can(permissions.expense.read, small, { untrusted: true }),
    ).toBe(false);
    const heard = instance([afterOutsideContent]);
    const outcomes: string[] = [];
    heard.on("decision", (event) => {
      // SAFETY: the instance emits a DecisionEvent on every 'decision' event.
      outcomes.push((event as DecisionEvent).outcome);
    });
    expect(
      heard.can(permissions.expense.read, small, { untrusted: true }),
    ).toBe(false);
    expect(heard.can(permissions.expense.read, small)).toBe(true);
    expect(outcomes).toStrictEqual(["approval-required", "granted"]);
  });

  it("combines with the other matchers: every one must hold", () => {
    const entries: readonly ApprovalPolicy[] = [
      {
        effects: ["external"],
        actors: ["agent"],
        untrusted: true,
        approval: "human",
      },
    ];
    const operation = {
      name: "export_expense",
      meta: { effects: ["read", "external"] },
    } as const;
    const asAgent = instance(entries, agent);
    expect(
      asAgent.decide(permissions.expense.read, small, {
        operation,
        untrusted: true,
      }).outcome,
    ).toBe("approval-required");
    expect(
      asAgent.decide(permissions.expense.read, small, { operation }).outcome,
    ).toBe("granted");
    expect(
      asAgent.decide(permissions.expense.read, small, { untrusted: true })
        .outcome,
    ).toBe("granted");
    expect(
      instance(entries).decide(permissions.expense.read, small, {
        operation,
        untrusted: true,
      }).outcome,
    ).toBe("granted");
  });

  it("leaves an entry without the matcher applying to every call", () => {
    const permdock = instance([
      { permission: "expense.read", approval: "human" },
    ]);
    for (const untrusted of [undefined, false, true]) {
      expect(
        permdock.decide(
          permissions.expense.read,
          small,
          untrusted === undefined ? {} : { untrusted },
        ).outcome,
      ).toBe("approval-required");
    }
  });

  it("only adds: the code's own approval stays without the flag", () => {
    const permdock = instance([
      { permission: "expense.pay", untrusted: true, approval: "human" },
    ]);
    expect(permdock.decide(permissions.expense.pay, small).outcome).toBe(
      "approval-required",
    );
    expect(
      permdock.decide(permissions.expense.pay, small, { untrusted: true })
        .outcome,
    ).toBe("approval-required");
  });

  it("refuses any value but true, so a bad entry denies", () => {
    for (const untrusted of [false, "true", 1, null]) {
      const entry = {
        permission: "expense.read",
        untrusted,
        approval: "human",
      };
      expect(validateApprovalPolicy(policy, entry)).toStrictEqual({
        ok: false,
        problem: "invalid",
      });
      // SAFETY: stands for a row a database source returned unchecked.
      const permdock = instance([entry as unknown as ApprovalPolicy]);
      expect(permdock.decide(permissions.expense.read, small).outcome).toBe(
        "denied",
      );
    }
    expect(validateApprovalPolicy(policy, afterOutsideContent)).toStrictEqual({
      ok: true,
    });
  });

  it("still needs risk or effects on an entry without a permission", () => {
    expect(
      validateApprovalPolicy(policy, { untrusted: true, approval: "human" }),
    ).toStrictEqual({ ok: false, problem: "invalid" });
    expect(
      validateApprovalPolicy(policy, {
        risk: ["high"],
        untrusted: true,
        approval: "human",
      }),
    ).toStrictEqual({ ok: true });
  });

  it("records untrusted on the decision event only when it is true", () => {
    const sink = memoryDecisionSink();
    const permdock = instance([afterOutsideContent], alice, { sink });
    permdock.decide(permissions.expense.read, small, { untrusted: true });
    permdock.decide(permissions.expense.read, small, { untrusted: false });
    permdock.decide(permissions.expense.read, small);
    // SAFETY: the sink holds only the three decision events written above.
    const events = sink.events() as readonly DecisionEvent[];
    expect(events.map((event) => event.untrusted)).toStrictEqual([
      true,
      undefined,
      undefined,
    ]);
    expect(events.map((event) => "untrusted" in event)).toStrictEqual([
      true,
      false,
      false,
    ]);
  });
});
