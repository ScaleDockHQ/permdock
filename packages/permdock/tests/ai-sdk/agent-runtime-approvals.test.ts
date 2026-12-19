import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { AiSdkContext, ToolApprovalCall } from "../../src/ai-sdk/index.ts";
import type { Principal } from "../../src/index.ts";

import { createPermDock } from "../../src/ai-sdk/index.ts";
import {
  memoryApprovalStore,
  resolveApproval,
} from "../../src/approvals/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";

const ORG_1 = "11111111-1111-4111-8111-111111111111";

const Invoice = z.object({
  id: z.string(),
  organization_id: z.string(),
  amount: z.number(),
});

const permissions = definePermissions({
  invoice: resource(Invoice, {
    id: "id",
    actions: ["read", "refund", "delete"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

const roles = defineRoles({
  support: { on: "organization" },
  supervisor: { on: "organization" },
});

const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { organization: { key: "organization_id" } },
    // SAFETY: tests pass a Principal or null from verified session lookup.
    subject: (user: unknown) => user as never,
    roles: [
      role(
        roles.support,
        [
          allow(permissions.invoice.read),
          allow(permissions.invoice.refund, {
            approval: { by: roles.supervisor },
          }),
        ],
        { on: "organization" },
      ),
      role(
        roles.supervisor,
        [allow(permissions.invoice.read), allow(permissions.invoice.refund)],
        { on: "organization" },
      ),
    ],
  },
);

const principalIn = (
  id: string,
  memberships: readonly {
    readonly scope: string;
    readonly id: string;
    readonly roles: readonly string[];
  }[],
): Principal => ({ id, kind: "user", memberships });

/**
 * Verified runtime envelope carrying user, tenant and actor — intentionally NOT
 * using `runtimeContext.user` so the test proves the adapter resolves verified
 * session/run state without assuming `runtimeContext.user`.
 */
type VerifiedAgentRuntimeContext = {
  readonly verifiedSession?: {
    readonly userId: string;
    readonly tenantId: string;
  };
  readonly agentActor?: {
    readonly kind: "agent";
    readonly id: string;
    readonly tools: readonly string[];
  };
  /** Unverified decoy field that must never be trusted as the principal. */
  readonly user?: Principal;
};

function isVerifiedRuntime(
  value: unknown,
): value is VerifiedAgentRuntimeContext {
  return typeof value === "object" && value !== null;
}

describe("agent runtime approvals integration (verified user/tenant/actor, grant, denial, approval, resume recheck)", () => {
  it("resolves verified user, tenant, and actor without assuming runtimeContext.user and enforces grant, denial, approval, and recheck on resume", async () => {
    const store = memoryApprovalStore();
    const principals = new Map<string, Principal>([
      [
        "u-support",
        principalIn("u-support", [
          { scope: "organization", id: ORG_1, roles: ["support"] },
        ]),
      ],
      [
        "u-supervisor",
        principalIn("u-supervisor", [
          { scope: "organization", id: ORG_1, roles: ["supervisor"] },
        ]),
      ],
    ]);

    const invoiceRow: z.infer<typeof Invoice> = {
      id: "inv-1",
      organization_id: ORG_1,
      amount: 500,
    };

    const permdock = createPermDock(policy, {
      store,
      subject: (ctx: AiSdkContext) => {
        if (!isVerifiedRuntime(ctx.runtimeContext)) {
          return null;
        }
        const session = ctx.runtimeContext.verifiedSession;
        if (session === undefined) {
          return null;
        }
        return principals.get(session.userId) ?? null;
      },
      tenant: (ctx: AiSdkContext) =>
        isVerifiedRuntime(ctx.runtimeContext)
          ? ctx.runtimeContext.verifiedSession?.tenantId
          : undefined,
      actor: (ctx: AiSdkContext) =>
        isVerifiedRuntime(ctx.runtimeContext)
          ? ctx.runtimeContext.agentActor
          : undefined,
      delegation: () => ({
        scopes: [
          permissions.invoice.read.scope,
          permissions.invoice.refund.scope,
          permissions.invoice.delete.scope,
        ],
      }),
      operations: {
        read_invoice: {
          permission: permissions.invoice.read,
          data: () => invoiceRow,
        },
        refund_invoice: {
          permission: permissions.invoice.refund,
          data: () => invoiceRow,
        },
        delete_invoice: {
          permission: permissions.invoice.delete,
          data: () => invoiceRow,
        },
      },
    });

    const verifiedRuntime: VerifiedAgentRuntimeContext = {
      verifiedSession: { userId: "u-support", tenantId: ORG_1 },
      agentActor: {
        kind: "agent",
        id: "agent-billing",
        tools: ["read_invoice", "refund_invoice", "delete_invoice"],
      },
    };

    // 0. Decoy `runtimeContext.user` without verifiedSession fails closed (denied)
    const decoyRuntime: VerifiedAgentRuntimeContext = {
      user: principalIn("u-supervisor", [
        { scope: "organization", id: ORG_1, roles: ["supervisor"] },
      ]),
    };
    const decoyDecision = await permdock.toolApproval({
      toolCall: {
        toolName: "read_invoice",
        toolCallId: "c0",
        input: { id: "inv-1" },
      },
      runtimeContext: decoyRuntime,
    });
    expect(decoyDecision).toMatchObject({ type: "denied" });

    // 1. Grant: read_invoice is approved directly
    const readCall: ToolApprovalCall = {
      toolCall: {
        toolName: "read_invoice",
        toolCallId: "c1",
        input: { id: "inv-1" },
      },
      runtimeContext: verifiedRuntime,
    };
    expect(await permdock.toolApproval(readCall)).toBe("approved");

    const readVerdict = await permdock.decideOperation(
      "read_invoice",
      { id: "inv-1" },
      { runtimeContext: verifiedRuntime },
    );
    expect(readVerdict.outcome).toBe("granted");

    // 2. Denial: delete_invoice is denied
    const deleteCall: ToolApprovalCall = {
      toolCall: {
        toolName: "delete_invoice",
        toolCallId: "c2",
        input: { id: "inv-1" },
      },
      runtimeContext: verifiedRuntime,
    };
    expect(await permdock.toolApproval(deleteCall)).toMatchObject({
      type: "denied",
    });

    const deleteVerdict = await permdock.decideOperation(
      "delete_invoice",
      { id: "inv-1" },
      { runtimeContext: verifiedRuntime },
    );
    expect(deleteVerdict.outcome).toBe("denied");

    // 3. Approval required: refund_invoice returns user-approval with a token
    const refundCall: ToolApprovalCall = {
      toolCall: {
        toolName: "refund_invoice",
        toolCallId: "c3",
        input: { id: "inv-1" },
      },
      runtimeContext: verifiedRuntime,
    };
    const refundDecision = await permdock.toolApproval(refundCall);
    expect(refundDecision).toMatchObject({ type: "user-approval" });
    if (
      typeof refundDecision !== "object" ||
      refundDecision.type !== "user-approval" ||
      !("token" in refundDecision)
    ) {
      throw new Error("Expected user-approval with token");
    }
    const approvalToken = refundDecision.token;
    expect(approvalToken).toBeTruthy();

    // 4a. Resume before approval is still blocked (not granted)
    const beforeApproval = await permdock.decideOperation(
      "refund_invoice",
      { id: "inv-1" },
      { runtimeContext: verifiedRuntime, permdockApproval: approvalToken },
    );
    expect(beforeApproval.outcome).not.toBe("granted");

    const supportPrincipal = principals.get("u-support");
    const supervisorPrincipal = principals.get("u-supervisor");
    if (supportPrincipal === undefined || supervisorPrincipal === undefined) {
      throw new Error("Missing test principals");
    }

    // 4b. Self-approval by requester is rejected
    await expect(
      resolveApproval(store, approvalToken, {
        status: "approved",
        by: { principal: supportPrincipal, context: {} },
      }),
    ).rejects.toThrow(/approver|self|cannot|own|requester/iu);

    // 4c. Distinct eligible supervisor approves the request
    await resolveApproval(store, approvalToken, {
      status: "approved",
      by: { principal: supervisorPrincipal, context: {} },
      note: "Verified customer receipt",
    });

    // 4d. Resume with approved token rechecks permissions and grants
    const afterApproval = await permdock.decideOperation(
      "refund_invoice",
      { id: "inv-1" },
      { runtimeContext: verifiedRuntime, permdockApproval: approvalToken },
    );
    expect(afterApproval.outcome).toBe("granted");

    // 4e. Replay of already-consumed approval token is not granted
    const replay = await permdock.decideOperation(
      "refund_invoice",
      { id: "inv-1" },
      { runtimeContext: verifiedRuntime, permdockApproval: approvalToken },
    );
    expect(replay.outcome).not.toBe("granted");
  });

  it("denies on resume when the caller's permission was revoked after approval was granted", async () => {
    const store = memoryApprovalStore();
    const principals = new Map<string, Principal>([
      [
        "u-support",
        principalIn("u-support", [
          { scope: "organization", id: ORG_1, roles: ["support"] },
        ]),
      ],
      [
        "u-supervisor",
        principalIn("u-supervisor", [
          { scope: "organization", id: ORG_1, roles: ["supervisor"] },
        ]),
      ],
    ]);

    const invoiceRow: z.infer<typeof Invoice> = {
      id: "inv-2",
      organization_id: ORG_1,
      amount: 900,
    };

    const permdock = createPermDock(policy, {
      store,
      subject: (ctx: AiSdkContext) =>
        isVerifiedRuntime(ctx.runtimeContext) &&
        ctx.runtimeContext.verifiedSession !== undefined
          ? (principals.get(ctx.runtimeContext.verifiedSession.userId) ?? null)
          : null,
      tenant: (ctx: AiSdkContext) =>
        isVerifiedRuntime(ctx.runtimeContext)
          ? ctx.runtimeContext.verifiedSession?.tenantId
          : undefined,
      actor: (ctx: AiSdkContext) =>
        isVerifiedRuntime(ctx.runtimeContext)
          ? ctx.runtimeContext.agentActor
          : undefined,
      delegation: () => ({
        scopes: [
          permissions.invoice.read.scope,
          permissions.invoice.refund.scope,
          permissions.invoice.delete.scope,
        ],
      }),
      operations: {
        refund_invoice: {
          permission: permissions.invoice.refund,
          data: () => invoiceRow,
        },
      },
    });

    const verifiedRuntime: VerifiedAgentRuntimeContext = {
      verifiedSession: { userId: "u-support", tenantId: ORG_1 },
      agentActor: {
        kind: "agent",
        id: "agent-billing",
        tools: ["read_invoice", "refund_invoice", "delete_invoice"],
      },
    };

    const decision = await permdock.toolApproval({
      toolCall: {
        toolName: "refund_invoice",
        toolCallId: "c10",
        input: { id: "inv-2" },
      },
      runtimeContext: verifiedRuntime,
    });
    if (
      typeof decision !== "object" ||
      decision.type !== "user-approval" ||
      !("token" in decision)
    ) {
      throw new Error("Expected user-approval with token");
    }

    const supervisorPrincipal = principals.get("u-supervisor");
    if (supervisorPrincipal === undefined) {
      throw new Error("Missing supervisor principal");
    }

    await resolveApproval(store, decision.token, {
      status: "approved",
      by: { principal: supervisorPrincipal, context: {} },
    });

    // Revoke u-support's role in ORG_1 before resume
    principals.set("u-support", principalIn("u-support", []));

    const resumed = await permdock.decideOperation(
      "refund_invoice",
      { id: "inv-2" },
      { runtimeContext: verifiedRuntime, permdockApproval: decision.token },
    );
    expect(resumed.outcome).toBe("denied");
  });
});
