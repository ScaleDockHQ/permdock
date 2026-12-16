import type { RequestContext } from "better-supabase";
import type { PermDockFor } from "permdock/better-supabase";

import {
  agentPermittedTools,
  agentRunContext,
} from "better-supabase/ai-sdk/agents";
import { requestMemo, sessionCacheKey } from "better-supabase/server";
import { memoryApprovalPolicySource } from "permdock";
import { authorizer, permdockFor } from "permdock/better-supabase";
import { describe, expect, it } from "vitest";

import { policy } from "../fixtures/partners/policy.ts";

const T1 = "20000000-0000-4000-8000-000000000001";
const UMA = "30000000-0000-4000-8000-000000000003";
const AGENT = "60000000-0000-4000-8000-000000000001";

const TOOLS = [
  "list_invoices",
  "update_invoice",
  "manage_billing",
  "audit_platform",
  "current_time",
  "undeclared",
  "misnamed",
] as const;

/** The permission of each tool, as the key better-supabase reads from a table. */
const PERMISSIONS = {
  list_invoices: "invoice.read",
  update_invoice: "invoice.update",
  manage_billing: "billing.manage",
  audit_platform: "platform.audit",
  current_time: false,
  misnamed: "invoice.nothing",
} as const;

/** A new claims object per call, as each verified request builds one. */
const claims = (): Record<string, unknown> => ({
  sub: UMA,
  role: "authenticated",
  tenant_id: T1,
  memberships: [{ scope: "organization", id: T1, roles: ["org_member"] }],
});

type Scope = {
  readonly memo: ReturnType<typeof requestMemo>;
  readonly sessionKey: string;
};

/** One request scope: its memo and the cache key of the verified session. */
const scope = (): Scope => ({
  memo: requestMemo(),
  sessionKey: sessionCacheKey({
    userId: UMA,
    sessionId: "40000000-0000-4000-8000-000000000001",
    authzVersion: 1,
  }),
});

const context = (shared: Scope): RequestContext & Scope => ({
  actor: { kind: "user", id: UMA },
  tenant: T1,
  claims: claims(),
  ...shared,
});

/** A run over every tool; it writes only when the app passes `write`. */
const runOf = (write: boolean): ReturnType<typeof agentRunContext> =>
  agentRunContext(
    { id: AGENT, organizationId: T1 },
    { userId: UMA, organizationId: T1 },
    TOOLS,
    undefined,
    write,
  );

const run = runOf(true);

/** An authorizer that counts the instances it builds. */
function counted(): {
  readonly authorizer: ReturnType<typeof authorizer>;
  readonly builds: () => number;
} {
  const shared = permdockFor({
    policy,
    options: {
      approvalPolicies: memoryApprovalPolicySource([
        { permission: "invoice.update", untrusted: true, approval: "human" },
      ]),
    },
  });
  let builds = 0;
  const counting: PermDockFor = Object.assign(
    (...args: Parameters<PermDockFor>) => {
      builds += 1;
      return shared(...args);
    },
    { sources: shared.sources },
  );
  return {
    authorizer: authorizer({ policy, permdockFor: counting }),
    builds: () => builds,
  };
}

describe("better-supabase agentPermittedTools over the PermDock authorizer", () => {
  it("lists the tools the caller may use from one instance", async () => {
    const pd = counted();
    const shown = await agentPermittedTools(pd.authorizer, TOOLS, {
      run,
      context: context(scope()),
      permissions: PERMISSIONS,
    });
    expect(
      Object.fromEntries(TOOLS.map((name, i) => [name, shown[i]])),
    ).toStrictEqual({
      list_invoices: true,
      update_invoice: true,
      manage_billing: false,
      audit_platform: false,
      current_time: true,
      undeclared: false,
      misnamed: false,
    });
    expect(pd.builds()).toBe(1);
  });

  it("hides a write tool from a run the app did not allow to write", async () => {
    const shown = await agentPermittedTools(counted().authorizer, TOOLS, {
      run: runOf(false),
      context: context(scope()),
      permissions: PERMISSIONS,
    });
    expect(TOOLS.filter((_, index) => shown[index] === true)).toStrictEqual([
      "list_invoices",
      "current_time",
    ]);
  });

  it("keeps a tool that needs approval listed after untrusted content", async () => {
    const pd = counted();
    const request = context(scope());
    const shown = await agentPermittedTools(pd.authorizer, TOOLS, {
      run,
      context: request,
      permissions: PERMISSIONS,
      untrusted: () => true,
    });
    expect(shown[TOOLS.indexOf("update_invoice")]).toBe(true);
    expect(shown[TOOLS.indexOf("manage_billing")]).toBe(false);

    const outcomes = await pd.authorizer.evaluations?.(
      [
        {
          subject: { type: "user", id: UMA, properties: { claims: claims() } },
          action: policy.permissions.invoice.update,
          resource: { type: "ai_tool", id: "update_invoice" },
          context: {
            tenant: T1,
            intent: "write",
            untrusted: true,
            actor: { kind: "agent", id: AGENT, tools: TOOLS, readOnly: false },
          },
        },
      ],
      { memo: request.memo, sessionKey: request.sessionKey },
    );
    expect(outcomes).toMatchObject([{ outcome: "approval-required" }]);
    expect(pd.builds()).toBe(1);
  });

  it("hides a tool the policy does not delegate to an agent", async () => {
    const shown = await agentPermittedTools(
      counted().authorizer,
      ["create_invoice", "list_invoices"],
      {
        run: agentRunContext(
          { id: AGENT, organizationId: T1 },
          { userId: UMA, organizationId: T1 },
          ["create_invoice", "list_invoices"],
        ),
        context: context(scope()),
        permissions: {
          create_invoice: "invoice.create",
          list_invoices: "invoice.read",
        },
      },
    );
    expect(shown).toStrictEqual([false, true]);
  });

  it("builds one instance for a scope that lists the tools again with new claims", async () => {
    const pd = counted();
    const shared = scope();
    const options = { run, permissions: PERMISSIONS };
    const first = await agentPermittedTools(pd.authorizer, TOOLS, {
      ...options,
      context: context(shared),
    });
    const second = await agentPermittedTools(pd.authorizer, TOOLS, {
      ...options,
      context: context(shared),
    });
    expect(second).toStrictEqual(first);
    expect(pd.builds()).toBe(1);

    await agentPermittedTools(pd.authorizer, TOOLS, {
      ...options,
      context: context(scope()),
    });
    expect(pd.builds()).toBe(2);
  });

  it("hides every tool with a permission from a caller without a membership", async () => {
    const pd = counted();
    const shown = await agentPermittedTools(pd.authorizer, TOOLS, {
      run,
      context: {
        ...context(scope()),
        claims: { ...claims(), memberships: [] },
      },
      permissions: PERMISSIONS,
    });
    expect(TOOLS.filter((_, index) => shown[index] === true)).toStrictEqual([
      "current_time",
    ]);
  });
});
