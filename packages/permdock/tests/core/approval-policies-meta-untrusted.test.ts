import { describe, expect, it } from "vitest";

import type { ApprovalPolicy } from "../../src/core/approval-policies.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  memoryApprovalPolicySource,
  validateApprovalPolicy,
} from "../../src/core/approval-policies.ts";
import { defineOperations } from "../../src/core/operations.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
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

const operations = defineOperations(permissions, {
  read_expense: {
    permission: permissions.expense.read,
    meta: { effects: ["read"], tags: ["finance"] },
  },
  export_expense: {
    permission: permissions.expense.read,
    meta: { effects: ["read", "external"], tags: ["finance", "export"] },
  },
  list_expense: {
    permission: permissions.expense.read,
    meta: { effects: ["read"] },
  },
});

function outcome(
  entries: readonly ApprovalPolicy[],
  operation: keyof typeof operations | undefined,
  untrusted?: boolean,
): string {
  const permdock = getPermDockSync(policy, alice, {
    approvalPolicies: memoryApprovalPolicySource(entries),
  });
  return permdock.decide(permissions.expense.read, small, {
    ...(operation === undefined ? {} : { operation: operations[operation] }),
    ...(untrusted === undefined ? {} : { untrusted }),
  }).outcome;
}

describe("ApprovalPolicySource meta and untrusted matching together", () => {
  it("loads an entry that names tags or effects next to untrusted", () => {
    for (const entry of [
      { tags: ["finance"], untrusted: true, approval: "human" },
      { effects: ["external"], untrusted: true, approval: "human" },
    ]) {
      expect(validateApprovalPolicy(policy, entry)).toStrictEqual({ ok: true });
    }
  });

  it("needs the tag and the untrusted call, never one of them alone", () => {
    const entries: readonly ApprovalPolicy[] = [
      { tags: ["finance"], untrusted: true, approval: "human" },
    ];
    expect(outcome(entries, "read_expense", true)).toBe("approval-required");
    expect(outcome(entries, "read_expense")).toBe("granted");
    expect(outcome(entries, "read_expense", false)).toBe("granted");
    expect(outcome(entries, "list_expense", true)).toBe("granted");
    expect(outcome(entries, undefined, true)).toBe("granted");
  });

  it("parks an external operation of an untrusted run and no other call", () => {
    const entries: readonly ApprovalPolicy[] = [
      { effects: ["external"], untrusted: true, approval: "human" },
    ];
    expect(outcome(entries, "export_expense", true)).toBe("approval-required");
    expect(outcome(entries, "export_expense")).toBe("granted");
    expect(outcome(entries, "read_expense", true)).toBe("granted");
  });

  it("keeps a trusted call under an entry that names the tag alone", () => {
    const entries: readonly ApprovalPolicy[] = [
      { tags: ["export"], approval: { by: "finance" } },
      { tags: ["finance"], untrusted: true, approval: "human" },
    ];
    expect(outcome(entries, "export_expense")).toBe("approval-required");
    expect(outcome(entries, "export_expense", true)).toBe("approval-required");
    expect(outcome(entries, "read_expense")).toBe("granted");
    expect(outcome(entries, "read_expense", true)).toBe("approval-required");
  });
});
