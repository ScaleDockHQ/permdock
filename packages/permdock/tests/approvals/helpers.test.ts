import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  ApprovalRequest,
  ApprovalStore,
} from "../../src/approvals/index.ts";
import type { Decision } from "../../src/core/decision.ts";
import type { Subject } from "../../src/core/subject.ts";
import type { Instant } from "../../src/core/time.ts";

import {
  DEFAULT_APPROVAL_TIMEOUT,
  DEFAULT_APPROVAL_TTL,
  cancelApprovals,
  consumeApproval,
  memoryApprovalStore,
  requestApproval,
  resolveApproval,
  resumeDecision,
  storedApprovalToken,
  summarizeSubject,
} from "../../src/approvals/index.ts";

const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();
const past = new Date(Date.now() - 1_000).toISOString();

function pending(
  token: string,
  overrides: Partial<ApprovalRequest> = {},
): ApprovalRequest {
  return {
    v: 1,
    id: token,
    token,
    permission: "post.delete",
    scope: "post:delete",
    resource: { type: "post", id: "42" },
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
const anonymous: Subject = { principal: null, context: {} };
const approver: Subject = {
  principal: {
    id: "u_9",
    roles: [],
    memberships: [{ scope: "tenant", id: "o_1", roles: ["admin"] }],
  },
  context: {},
};

function required(token: string, approval: unknown = "human"): Decision {
  // SAFETY: an approval-required decision whose grant carries only the fields the approval code reads.
  return {
    outcome: "approval-required",
    subject: requester,
    grant: {
      effect: "allow",
      permission: "post.delete",
      role: "member",
      approval,
    },
    token,
  } as unknown as Decision;
}

const STALE_ON_CHANGE = { by: "admin", staleOn: "resource-change" };

function pendingOf(
  token: string,
  approval?: unknown,
): Extract<Decision, { readonly outcome: "approval-required" }> {
  const decision = required(token, approval);
  if (decision.outcome !== "approval-required") {
    throw new Error("expected approval-required");
  }
  return decision;
}

const deletePost = {
  key: "post.delete",
  scope: "post:delete",
  resource: "post",
};

function approved(token: string, overrides: Partial<ApprovalRequest> = {}) {
  const store = memoryApprovalStore();
  void store.create(pending(token, overrides));
  void store.resolve(token, { status: "approved", by: approver });
  return store;
}

function resume(input: {
  readonly decision: Decision;
  readonly store: ApprovalStore | undefined;
  readonly token: string | undefined;
  readonly subject?: Subject;
  readonly permission?: typeof deletePost;
  readonly resource?: { readonly type: string; readonly id?: string };
  readonly consume?: boolean;
}) {
  return resumeDecision({
    permission: deletePost,
    subject: requester,
    resource: { type: "post", id: "42" },
    adapter: "test",
    ...input,
  });
}

const detailOf = (decision: Decision): unknown =>
  decision.outcome === "denied"
    ? decision.denials[0]?.detail
    : decision.outcome;

describe(summarizeSubject, () => {
  it("keeps an anonymous principal and defaults missing roles", () => {
    expect(summarizeSubject(anonymous)).toStrictEqual({ principal: null });
    expect(
      summarizeSubject({ principal: { id: "u" }, context: {} }),
    ).toStrictEqual({ principal: { id: "u", roles: [] } });
  });
});

describe(requestApproval, () => {
  it.each([
    ["Unix seconds", 1_700_000_000],
    ["a Date", new Date("2026-03-01T10:00:00.000Z")],
    ["a NaN instant", { epochMilliseconds: Number.NaN }],
  ])("throws a RangeError when now is %s", async (_, now) => {
    const store = memoryApprovalStore();
    // SAFETY: the values test what a caller without types can pass.
    const at = now as Instant;
    await expect(
      requestApproval(store, pendingOf("t-now"), {
        permission: deletePost,
        subject: requester,
        now: at,
      }),
    ).rejects.toThrow(RangeError);
    expect(() => store.expire(at)).toThrow(RangeError);
  });

  it("stores the application's x on the request and refuses one that is not plain JSON", async () => {
    const store = memoryApprovalStore();
    const request = await requestApproval(store, pendingOf("t-x"), {
      permission: deletePost,
      subject: requester,
      x: { ticket: "OPS-12" },
    });
    expect((await store.get(request.token))?.x).toStrictEqual({
      ticket: "OPS-12",
    });
    await expect(
      requestApproval(store, pendingOf("t-bad-x"), {
        permission: deletePost,
        subject: requester,
        // SAFETY: the value tests what a caller without types can pass.
        x: new Map() as never,
      }),
    ).rejects.toThrow("plain JSON");
  });

  it("copies quorum and escalation onto the request and caps the ttl by the grant", async () => {
    const store = memoryApprovalStore();
    const now = new Date("2026-03-01T10:00:00.000Z");
    const grant = {
      by: { kind: "role", role: "admin", scope: "global" },
      quorum: 2,
      ttl: 1800,
      escalation: {
        after: 600,
        to: { kind: "role", role: "auditor", scope: "global" },
      },
    };
    const request = await requestApproval(store, pendingOf("t-q", grant), {
      permission: deletePost,
      subject: requester,
      now: { epochMilliseconds: now.getTime() },
    });
    const { ttl: _ttl, ...approvers } = grant;
    expect(request.approvers).toStrictEqual(approvers);
    expect(request.approvals).toBeUndefined();
    expect(request.expiresAt).toBe("2026-03-01T10:30:00.000Z");
    const longer = await requestApproval(
      store,
      pendingOf("t-long", { ...grant, ttl: 14_400 }),
      {
        permission: deletePost,
        subject: requester,
        now: { epochMilliseconds: now.getTime() },
        ttl: 60 * 60,
      },
    );
    expect(longer.expiresAt).toBe("2026-03-01T11:00:00.000Z");
    const plain = await requestApproval(store, pendingOf("t-plain"), {
      permission: deletePost,
      subject: requester,
      now: { epochMilliseconds: now.getTime() },
      ttl: 60,
    });
    expect(plain.expiresAt).toBe("2026-03-01T10:01:00.000Z");
  });
});

describe("resumeDecision edges", () => {
  it("denies a matching token when there is no store", async () => {
    expect(
      detailOf(
        await resume({
          decision: required("t1"),
          store: undefined,
          token: "t1",
        }),
      ),
    ).toBe("approval-not-found");
  });

  it("returns the decision unchanged for a foreign token without a store", async () => {
    const { outcome } = await resume({
      decision: required("t1"),
      store: undefined,
      token: "other",
    });
    expect(outcome).toBe("approval-required");
  });

  it.each<[string, Partial<ApprovalRequest>]>([
    ["another permission", { permission: "post.update" }],
    ["another row", { resource: { type: "post", id: "7" } }],
    [
      "another principal",
      { subject: { principal: { id: "someone-else", roles: [] } } },
    ],
  ])("denies a token issued for %s", async (_label, overrides) => {
    const store = approved("t1", overrides);
    expect(
      detailOf(await resume({ decision: required("t1"), store, token: "t1" })),
    ).toBe("approval-mismatch");
  });

  it("denies an approved token presented by an anonymous caller", async () => {
    const store = approved("t1");
    expect(
      detailOf(
        await resume({
          decision: required("t1"),
          store,
          token: "t1",
          subject: anonymous,
        }),
      ),
    ).toBe("approval-mismatch");
  });

  it("does not consume when consume is false", async () => {
    const store = approved("t1");
    const { outcome } = await resume({
      decision: required("t1"),
      store,
      token: "t1",
      consume: false,
    });
    expect(outcome).toBe("granted");
    expect((await store.get("t1"))?.consumedAt).toBeUndefined();
  });

  it("denies when the store throws while inspecting", async () => {
    const store: ApprovalStore = {
      ...memoryApprovalStore(),
      expire: () => Promise.reject(new Error("down")),
    };
    expect(
      detailOf(await resume({ decision: required("t1"), store, token: "t1" })),
    ).toBe("approval-not-found");
  });

  it("denies a stale token for an earlier version of the row", async () => {
    const store = approved("t-old");
    expect(
      await resume({
        decision: required("t-new", STALE_ON_CHANGE),
        store,
        token: "t-old",
      }),
    ).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "stale-approval" }],
    });
  });

  it("asks again when the stale check cannot match the token", async () => {
    const failing: ApprovalStore = {
      ...approved("t-old"),
      get: () => Promise.reject(new Error("down")),
    };
    const { outcome } = await resume({
      decision: required("t-new", STALE_ON_CHANGE),
      store: failing,
      token: "t-old",
    });
    expect(outcome).toBe("approval-required");
    const store = approved("t-old");
    expect(
      (
        await resume({
          decision: required("t-new", STALE_ON_CHANGE),
          store,
          token: "t-old",
          subject: anonymous,
        })
      ).outcome,
    ).toBe("approval-required");
  });
});

describe("resumeDecision ttl", () => {
  const openFor = async (
    ttl: number | undefined,
    approval: unknown = "human",
    store: ApprovalStore = memoryApprovalStore(),
  ): Promise<number> => {
    const before = Date.now();
    await resumeDecision({
      decision: required("t-ttl", approval),
      permission: deletePost,
      subject: requester,
      store,
      resource: { type: "post", id: "42" },
      adapter: "test",
      token: undefined,
      ...(ttl === undefined ? {} : { ttl }),
    });
    const request = await store.get("t-ttl");
    if (request === null) {
      throw new Error("expected a request");
    }
    return Date.parse(request.expiresAt) - before;
  };

  it("opens the request for ttl seconds instead of the one-hour default", async () => {
    const day = 24 * 60 * 60;
    expect(await openFor(day)).toBeGreaterThan(day * 1000 - 5_000);
    expect(await openFor(day)).toBeLessThanOrEqual(day * 1000 + 5_000);
    expect(DEFAULT_APPROVAL_TTL).toBe(3600);
    expect(await openFor(undefined)).toBeLessThanOrEqual(
      DEFAULT_APPROVAL_TTL * 1000 + 5_000,
    );
  });

  it("defaults to the store's ttl, which the call's ttl overrides", async () => {
    const twoHours = 2 * 60 * 60;
    const minute = 60;
    const store = (): ApprovalStore => memoryApprovalStore({ ttl: twoHours });
    expect(await openFor(undefined, "human", store())).toBeGreaterThan(
      twoHours * 1000 - 5_000,
    );
    expect(await openFor(minute, "human", store())).toBeLessThanOrEqual(
      minute * 1000 + 5_000,
    );
  });

  it("refuses a store ttl that is not whole seconds", () => {
    for (const ttl of [0, -1, 1.5, 3_600_000.5]) {
      expect(() => memoryApprovalStore({ ttl })).toThrow(RangeError);
    }
  });

  it("is still capped by the grant's approval.ttl", async () => {
    const day = 24 * 60 * 60;
    expect(await openFor(day, { by: "admin", ttl: 1800 })).toBeLessThanOrEqual(
      30 * 60 * 1000 + 5_000,
    );
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses ttl %s",
    async (ttl) => {
      await expect(openFor(ttl)).rejects.toThrow(RangeError);
    },
  );
});

describe("resumeDecision timeout", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  const never = (): Promise<never> =>
    new Promise<never>(() => {
      // Never settles.
    });
  const hanging = (overrides: Partial<ApprovalStore> = {}): ApprovalStore => ({
    create: never,
    get: never,
    resolve: never,
    list: never,
    expire: never,
    consume: never,
    ...overrides,
  });

  /** What `promise` settles to after `ms` of fake time, or `"hung"`. */
  const after = async (
    promise: Promise<Decision>,
    ms: number,
  ): Promise<Decision | "hung"> => {
    let settled: Decision | "hung" = "hung";
    void promise.then((decision) => {
      settled = decision;
    });
    await vi.advanceTimersByTimeAsync(ms);
    return settled;
  };

  const unavailable = {
    outcome: "denied",
    denials: [{ role: null, reason: "approval-unavailable" }],
    alternatives: [],
  };

  it("denies with approval-unavailable when the store has not answered within the default", async () => {
    expect(DEFAULT_APPROVAL_TIMEOUT).toBe(5000);
    for (const token of ["t1", undefined]) {
      const call = resume({
        decision: required("t1"),
        store: hanging(),
        token,
      });
      expect(await after(call, DEFAULT_APPROVAL_TIMEOUT - 1)).toBe("hung");
      expect(await after(call, 1)).toStrictEqual(unavailable);
    }
  });

  it("waits the store's timeout, which the call's timeout overrides", async () => {
    const store = hanging({ timeout: 200 });
    const call = resume({ decision: required("t1"), store, token: "t1" });
    expect(await after(call, 199)).toBe("hung");
    expect(await after(call, 1)).toStrictEqual(unavailable);
    const short = resumeDecision({
      decision: required("t1"),
      permission: deletePost,
      subject: requester,
      store,
      resource: { type: "post", id: "42" },
      adapter: "test",
      token: "t1",
      timeout: 50,
    });
    expect(await after(short, 50)).toStrictEqual(unavailable);
  });

  it("answers as the store does and leaves no timer behind when it answers in time", async () => {
    const store = approved("t1");
    const decision = await resume({
      decision: required("t1"),
      store,
      token: "t1",
    });
    expect(decision.outcome).toBe("granted");
    expect(vi.getTimerCount()).toBe(0);
    // A resume calls expire twice (to inspect, then to consume): 1998 ms.
    const slow: ApprovalStore = {
      ...approved("t2"),
      timeout: 2000,
      expire: () =>
        new Promise<number>((resolve) => {
          setTimeout(() => {
            resolve(0);
          }, 999);
        }),
    };
    const late = resume({ decision: required("t2"), store: slow, token: "t2" });
    expect(await after(late, 1998)).toMatchObject({ outcome: "granted" });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("still rejects when the store rejects before the timeout", async () => {
    const failing = hanging({
      create: () => Promise.reject(new Error("down")),
    });
    await expect(
      resume({ decision: required("t1"), store: failing, token: undefined }),
    ).rejects.toThrow("down");
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31])(
    "refuses timeout %s",
    async (timeout) => {
      await expect(
        resume({
          decision: required("t1"),
          store: { ...memoryApprovalStore(), timeout },
          token: "t1",
        }),
      ).rejects.toThrow(RangeError);
    },
  );

  it("answers undefined from storedApprovalToken when the store does not answer in time", async () => {
    const lookup = storedApprovalToken(
      hanging({ timeout: 100 }),
      required("t1"),
    );
    let token: string | undefined = "hung";
    void lookup.then((value) => {
      token = value;
    });
    await vi.advanceTimersByTimeAsync(100);
    expect(token).toBeUndefined();
  });
});

describe(consumeApproval, () => {
  it("reports a store that lost the race to consume", async () => {
    const store: ApprovalStore = { ...approved("t1"), consume: () => null };
    expect(await consumeApproval(store, "t1")).toStrictEqual({
      ok: false,
      cause: "approval-consumed",
    });
  });
});

describe(cancelApprovals, () => {
  it("uses the store cancel when there is one", async () => {
    const cancel = vi.fn<NonNullable<ApprovalStore["cancel"]>>(() => 3);
    const store: ApprovalStore = { ...memoryApprovalStore(), cancel };
    expect(await cancelApprovals(store, { tenant: "o_1" }, { by: "ops" })).toBe(
      3,
    );
  });

  it("rejects each pending request as the system when the store has no cancel", async () => {
    const inner = memoryApprovalStore();
    void inner.create(pending("a"));
    void inner.create(pending("b"));
    void inner.create(pending("c"));
    const store: ApprovalStore = {
      create: (record) => inner.create(record),
      get: (token) => inner.get(token),
      list: (query) => inner.list(query),
      expire: (now) => inner.expire(now),
      consume: (token, now) => inner.consume(token, now),
      resolve: (token, verdict) => {
        if (token === "c") {
          throw new Error("conflict");
        }
        return inner.resolve(token, verdict);
      },
    };
    expect(
      await cancelApprovals(store, {}, { by: "ops", note: "offboarding" }),
    ).toBe(2);
    expect(inner.get("a")).toMatchObject({ status: "rejected" });
    expect(inner.get("c")).toMatchObject({ status: "pending" });
  });
});

describe(storedApprovalToken, () => {
  it.each<
    [string, Partial<ApprovalRequest> | null, boolean, string | undefined]
  >([
    ["no record", null, false, undefined],
    ["a pending record", {}, false, undefined],
    ["a pending record when pending denies", {}, true, "t1"],
    ["an expired record", { status: "expired" }, false, undefined],
    [
      "a record past its expiry",
      { status: "approved", expiresAt: past },
      false,
      undefined,
    ],
    ["an approved record", { status: "approved" }, false, "t1"],
    ["a rejected record", { status: "rejected" }, false, "t1"],
  ])("answers %s", async (_label, overrides, denyPending, expected) => {
    const store = memoryApprovalStore();
    if (overrides !== null) {
      void store.create(pending("t1", overrides));
    }
    expect(
      await storedApprovalToken(store, required("t1"), { denyPending }),
    ).toBe(expected);
  });

  it("answers undefined without a store, for another outcome and when the store throws", async () => {
    const failing: ApprovalStore = {
      ...memoryApprovalStore(),
      get: () => Promise.reject(new Error("down")),
    };
    // SAFETY: a denied decision; storedApprovalToken only reads outcome.
    const denied = {
      outcome: "denied",
      denials: [],
      alternatives: [],
    } as Decision;
    expect([
      await storedApprovalToken(undefined, required("t1")),
      await storedApprovalToken(memoryApprovalStore(), denied),
      await storedApprovalToken(failing, required("t1")),
    ]).toStrictEqual([undefined, undefined, undefined]);
  });

  it("reads expiry against the now option", async () => {
    const store = memoryApprovalStore();
    void store.create(pending("t1", { status: "approved" }));
    const later = new Date(Date.parse(future) + 1_000);
    expect([
      await storedApprovalToken(store, required("t1")),
      await storedApprovalToken(store, required("t1"), {
        now: { epochMilliseconds: later.getTime() },
      }),
    ]).toStrictEqual(["t1", undefined]);
  });

  it("resumes a call in an application gate without the caller carrying the token", async () => {
    const store = memoryApprovalStore();
    const decision = required("t1");
    const resource = { type: "post", id: "42" };
    const gate = async (): Promise<Decision> =>
      resumeDecision({
        decision,
        permission: deletePost,
        subject: requester,
        store,
        resource,
        adapter: "app",
        token: await storedApprovalToken(store, decision),
      });
    expect((await gate()).outcome).toBe("approval-required");
    await resolveApproval(store, "t1", { status: "approved", by: approver });
    expect((await gate()).outcome).toBe("granted");
    const again = await gate();
    expect(again.outcome).toBe("denied");
  });
});
