import { describe, expect, it } from "vitest";

import type { ApprovalRequest } from "../../src/approvals/index.ts";
import type { Subject } from "../../src/core/subject.ts";

import { isApprovalRequirement } from "../../src/approvals/approvers-shape.ts";
import {
  memoryApprovalStore,
  resolveApproval,
} from "../../src/approvals/index.ts";
import { parseApprovalRequest } from "../../src/approvals/index.ts";
import {
  approvalOptionSchema,
  approvalRequirementSchema,
} from "../../src/core/approval-schema.ts";
import { checkSchema } from "../../src/core/json-schema.ts";

const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();

function pending(
  token: string,
  approvers: NonNullable<ApprovalRequest["approvers"]>,
): ApprovalRequest {
  return {
    v: 1,
    id: token,
    token,
    permission: "post.delete",
    scope: "post:delete",
    resource: { type: "post", id: "42" },
    subject: { principal: { id: "u_1", roles: ["member"] } },
    approvers,
    detail: "post.delete requires approval.",
    createdAt: new Date().toISOString(),
    expiresAt: future,
    status: "pending",
  };
}

const confirm: NonNullable<ApprovalRequest["approvers"]> = {
  by: { kind: "authenticated" },
  mode: "confirm",
};

const self: Subject = {
  principal: { id: "u_1", roles: ["member"] },
  context: {},
};

const colleague: Subject = {
  principal: { id: "u_2", roles: ["member"] },
  context: {},
};

describe("approval mode", () => {
  it("lets the principal confirm their own request", async () => {
    const store = memoryApprovalStore();
    await store.create(pending("pd1.confirm", confirm));
    await expect(
      resolveApproval(store, "pd1.confirm", { status: "approved", by: self }),
    ).resolves.toMatchObject({ status: "approved", resolvedBy: "u_1" });
  });

  it.each<[string, Subject]>([
    [
      "an agent acting for another member",
      { ...colleague, actor: { id: "agent_1", kind: "ai-sdk" } },
    ],
    [
      "a delegated token",
      { ...colleague, delegation: { scopes: ["posts:write"] } },
    ],
    [
      "a service principal",
      {
        principal: { id: "svc_1", roles: ["member"], kind: "service" },
        context: {},
      },
    ],
  ])("never accepts %s, under confirm or authorize", async (_label, by) => {
    for (const [token, approvers] of [
      ["pd1.confirm-agent", confirm],
      ["pd1.authorize-agent", { by: { kind: "authenticated" } }],
    ] as const) {
      const store = memoryApprovalStore();
      await store.create(pending(token, approvers));
      await expect(
        resolveApproval(store, token, { status: "approved", by }),
      ).rejects.toMatchObject({ code: "approver-not-eligible" });
      expect((await store.get(token))?.status).toBe("pending");
    }
  });
});

describe("approval mode with the principal's own agent", () => {
  it("refuses the principal confirming through an agent", async () => {
    const store = memoryApprovalStore();
    await store.create(pending("pd1.self-agent", confirm));
    await expect(
      resolveApproval(store, "pd1.self-agent", {
        status: "approved",
        by: { ...self, actor: { id: "agent_1", kind: "ai-sdk" } },
      }),
    ).rejects.toMatchObject({ code: "approver-not-eligible" });
  });
});

/**
 * Approval shapes from before 0.17: the combinator in `mode`, or a boolean
 * `distinct`.
 */
const PRE_017 = [
  { stages: [{ by: { kind: "authenticated" } }], mode: "sequential" },
  { stages: [{ by: { kind: "authenticated" } }], mode: "all" },
  { by: { kind: "authenticated" }, mode: "any" },
  { by: { kind: "authenticated" }, distinct: true },
  { by: { kind: "authenticated" }, distinct: false },
] as const;

describe("pre-0.17 stored approvals", () => {
  it("fail the approval schema the catalog, pushed policies and requests share", () => {
    for (const shape of PRE_017) {
      const issues: { message: string }[] = [];
      checkSchema(approvalOptionSchema, shape, [], issues);
      expect({ shape, failed: issues.length > 0 }).toStrictEqual({
        shape,
        failed: true,
      });
    }
    const issues: { message: string }[] = [];
    checkSchema(
      approvalOptionSchema,
      { combine: "all", mode: "confirm" },
      [],
      issues,
    );
    expect(issues).toStrictEqual([]);
  });

  it("fail isApprovalRequirement exactly where they fail the schema", () => {
    const shapes: unknown[] = [
      ...PRE_017,
      { combine: "all", mode: "confirm", stages: [{ by: {}, quorum: 2 }] },
      { by: {}, quorum: 0 },
      { by: {}, ttl: 1.5 },
      { by: {}, escalation: { after: 60, to: {} } },
      { by: {}, escalation: { after: 0, to: {} } },
      { stages: [{ quorum: 1 }] },
      { by: {}, fallback: "confirm", staleOn: "resource-change" },
      { by: {}, fallback: "deny" },
      "human",
      null,
      [],
    ];
    for (const shape of shapes) {
      const issues: { message: string }[] = [];
      checkSchema(approvalRequirementSchema, shape, [], issues);
      expect({ shape, valid: isApprovalRequirement(shape) }).toStrictEqual({
        shape,
        valid: issues.length === 0,
      });
    }
  });

  it("are not read as an approval request", () => {
    for (const shape of PRE_017) {
      // SAFETY: a stored record from before 0.17, which the type no longer describes.
      const approvers = shape as unknown as NonNullable<
        ApprovalRequest["approvers"]
      >;
      expect(parseApprovalRequest(pending("pd1.old", approvers))).toBeNull();
    }
  });

  it("deny every resolve from a store that kept one", async () => {
    for (const [index, shape] of PRE_017.entries()) {
      const store = memoryApprovalStore();
      // SAFETY: a stored record from before 0.17, which the type no longer describes.
      const approvers = shape as unknown as NonNullable<
        ApprovalRequest["approvers"]
      >;
      await store.create(pending(`pd1.old${String(index)}`, approvers));
      await expect(
        resolveApproval(store, `pd1.old${String(index)}`, {
          status: "approved",
          by: { principal: { id: "u_b", roles: [] }, context: {} },
        }),
      ).rejects.toThrow(/fails closed/u);
      expect((await store.get(`pd1.old${String(index)}`))?.status).toBe(
        "pending",
      );
    }
  });

  it("fails closed when a stored request still uses mode sequential", async () => {
    const store = memoryApprovalStore();
    // SAFETY: a stored record from before 0.17, which the type no longer describes.
    const legacy = {
      stages: [
        { by: { kind: "user", id: "u_a" } },
        { by: { kind: "user", id: "u_b" } },
      ],
      mode: "sequential",
    } as unknown as NonNullable<ApprovalRequest["approvers"]>;
    await store.create(pending("pd1.legacy", legacy));
    await expect(
      resolveApproval(store, "pd1.legacy", {
        status: "approved",
        by: { principal: { id: "u_b", roles: [] }, context: {} },
      }),
    ).rejects.toThrow(/fails closed/u);
  });
});
