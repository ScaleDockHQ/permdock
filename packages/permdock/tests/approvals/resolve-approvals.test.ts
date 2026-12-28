import { describe, expect, it } from "vitest";

import type {
  ApprovalRequest,
  ApprovalStore,
} from "../../src/approvals/index.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  memoryApprovalStore,
  resolveApprovals,
} from "../../src/approvals/index.ts";

const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();

function pending(
  token: string,
  overrides: Partial<ApprovalRequest> = {},
): ApprovalRequest {
  return {
    v: 1,
    id: `apr-${token}`,
    token,
    permission: "post.delete",
    scope: "post:delete",
    resource: { type: "post", id: token },
    subject: { principal: { id: "u_1", roles: ["member"], tenant: "o_1" } },
    detail: "post.delete requires human approval.",
    createdAt: new Date().toISOString(),
    expiresAt: future,
    status: "pending",
    ...overrides,
  };
}

const requester: Subject = {
  principal: { id: "u_1", roles: ["member"], tenant: "o_1" },
  context: {},
};
const approver: Subject = {
  principal: {
    id: "u_9",
    roles: [],
    memberships: [{ scope: "tenant", id: "o_1", roles: ["admin"] }],
  },
  context: {},
};

async function storeWith(
  ...requests: readonly ApprovalRequest[]
): Promise<ApprovalStore> {
  const store = memoryApprovalStore();
  for (const request of requests) {
    await store.create(request);
  }
  return store;
}

function summary(
  results: Awaited<ReturnType<typeof resolveApprovals>>,
): readonly unknown[] {
  return results.map((result) =>
    result.ok
      ? [result.token, result.request.id, result.request.status]
      : [result.token, result.cause],
  );
}

describe(resolveApprovals, () => {
  it("resolves each token as its own record, in input order", async () => {
    const store = await storeWith(pending("t1"), pending("t2"));
    const results = await resolveApprovals(store, ["t2", "t1"], {
      status: "approved",
      by: approver,
    });
    expect(summary(results)).toStrictEqual([
      ["t2", "apr-t2", "approved"],
      ["t1", "apr-t1", "approved"],
    ]);
    expect((await store.get("t1"))?.consumedAt).toBeUndefined();
    expect((await store.consume("t1"))?.consumedAt).toStrictEqual(
      expect.any(String),
    );
    expect(await store.consume("t1")).toBeNull();
    expect((await store.consume("t2"))?.id).toBe("apr-t2");
  });

  it("answers one result per token and keeps resolving after a failure", async () => {
    const store = await storeWith(
      pending("t1"),
      pending("t2", {
        subject: { principal: { id: "u_9", roles: [], tenant: "o_1" } },
      }),
      pending("t3", {
        subject: {
          principal: { id: "u_1", roles: ["member"], tenant: "o_1" },
          actor: { id: "u_9", kind: "agent" },
        },
      }),
      pending("t4", { status: "rejected" }),
      pending("t5"),
    );
    const results = await resolveApprovals(
      store,
      ["t1", "t2", "t3", "t4", "missing", "t5"],
      { status: "approved", by: approver },
    );
    expect(summary(results)).toStrictEqual([
      ["t1", "apr-t1", "approved"],
      ["t2", "approver-is-principal"],
      ["t3", "approver-is-actor"],
      ["t4", "approval-not-pending"],
      ["missing", "approval-not-found"],
      ["t5", "apr-t5", "approved"],
    ]);
    expect((await store.get("t2"))?.status).toBe("pending");
    expect((await store.get("t3"))?.status).toBe("pending");
  });

  it("resolves a repeated token once and answers it once", async () => {
    const store = await storeWith(pending("t1"));
    const results = await resolveApprovals(store, ["t1", "t1"], {
      status: "rejected",
      by: approver,
    });
    expect(summary(results)).toStrictEqual([["t1", "apr-t1", "rejected"]]);
  });

  it("refuses the requester for every token", async () => {
    const store = await storeWith(pending("t1"), pending("t2"));
    const results = await resolveApprovals(store, ["t1", "t2"], {
      status: "approved",
      by: requester,
    });
    expect(summary(results)).toStrictEqual([
      ["t1", "approver-is-principal"],
      ["t2", "approver-is-principal"],
    ]);
  });

  it("answers approval-unavailable for a token the store failed on, and never throws", async () => {
    const inner = await storeWith(pending("t1"), pending("t2"));
    const store: ApprovalStore = {
      ...inner,
      get: (token) => {
        if (token === "t1") {
          throw new Error("store is down");
        }
        return inner.get(token);
      },
    };
    const results = await resolveApprovals(
      store,
      // SAFETY: the values test what a caller without types can pass.
      ["t1", 7 as never, "", "t2"],
      { status: "approved", by: approver },
    );
    expect(summary(results)).toStrictEqual([
      ["t1", "approval-unavailable"],
      ["t2", "apr-t2", "approved"],
    ]);
  });
});
