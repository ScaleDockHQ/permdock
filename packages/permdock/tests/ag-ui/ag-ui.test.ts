import { describe, expect, it } from "vitest";

import type { ResumeInterruptsOptions } from "../../src/ag-ui/index.ts";
import type {
  ApprovalRequest,
  ApprovalStore,
} from "../../src/approvals/index.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  approvalInterrupt,
  interruptedRun,
  resumeInterrupts,
} from "../../src/ag-ui/index.ts";
import { memoryApprovalStore } from "../../src/approvals/index.ts";
import { user } from "../../src/core/approvers.ts";

function request(overrides: Partial<ApprovalRequest> = {}): ApprovalRequest {
  return {
    v: 1,
    id: "apr_1",
    token: "pd1.token",
    permission: "payment.send",
    scope: "payment:send",
    resource: { type: "payment", id: "p1" },
    subject: {
      principal: { id: "u_ada", roles: ["member"] },
      actor: { id: "agent:1", kind: "agent" },
    },
    approvers: { by: user("u_ada"), mode: "confirm" },
    detail: "payment.send requires approval.",
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
    status: "pending",
    ...overrides,
  };
}

const ada: Subject = { principal: { id: "u_ada", roles: [] }, context: {} };
const eve: Subject = { principal: { id: "u_eve", roles: [] }, context: {} };
const needsCfo = { approvers: { by: user("u_cfo") } };

function stored(...requests: readonly ApprovalRequest[]): ApprovalStore {
  const store = memoryApprovalStore();
  for (const item of requests) {
    void store.create(item);
  }
  return store;
}

const answer = (
  store: ApprovalStore,
  resume: unknown,
  options: Partial<ResumeInterruptsOptions> = {},
) => resumeInterrupts(store, resume, { subject: ada, ...options });

const yes = {
  interruptId: "apr_1",
  status: "resolved",
  payload: { approved: true },
};

describe(resumeInterrupts, () => {
  it("never approves from the input when the grant needs someone else", async () => {
    const store = stored(request(needsCfo));
    expect(await answer(store, [yes])).toStrictEqual([
      {
        interruptId: "apr_1",
        status: "pending",
        refusal: "approver-is-principal",
      },
    ]);
    expect(await store.get("pd1.token")).toMatchObject({ status: "pending" });
  });

  it("reports another person's request as one that does not exist", async () => {
    const store = stored(request());
    expect(await answer(store, [yes], { subject: eve })).toStrictEqual([
      { interruptId: "apr_1", status: "refused", cause: "approval-not-found" },
    ]);
    expect(
      await answer(store, [yes], { subject: { principal: null, context: {} } }),
    ).toMatchObject([{ status: "refused" }]);
    expect(await store.get("pd1.token")).toMatchObject({ status: "pending" });
  });

  it.each([
    ["no list", undefined],
    ["an empty list", []],
    ["no payload", [{ interruptId: "apr_1", status: "resolved" }]],
    ["a string verdict", [{ ...yes, payload: { approved: "true" } }]],
    [
      "an oversized note",
      [{ ...yes, payload: { approved: true, note: "x".repeat(2001) } }],
    ],
    ["an unknown status", [{ ...yes, status: "done" }]],
    [
      "two answers for one interrupt",
      [yes, { ...yes, payload: { approved: false } }],
    ],
  ])("keeps an interrupt waiting on %s", async (_name, resume) => {
    const store = stored(request());
    expect(
      await answer(store, resume, { interruptIds: ["apr_1"] }),
    ).toStrictEqual([{ interruptId: "apr_1", status: "pending" }]);
  });

  it("answers every interrupt the thread waits for", async () => {
    const store = stored(request(), request({ id: "apr_2", token: "pd1.two" }));
    expect(
      await answer(store, [yes], { interruptIds: ["apr_1", "apr_2"] }),
    ).toStrictEqual([
      { interruptId: "apr_1", status: "approved", token: "pd1.token" },
      { interruptId: "apr_2", status: "pending" },
    ]);
  });

  it("refuses a rejected, an expired and a consumed approval", async () => {
    const store = stored(request());
    expect(
      await answer(store, [
        { ...yes, payload: { approved: false, note: "no" } },
      ]),
    ).toStrictEqual([
      { interruptId: "apr_1", status: "refused", cause: "approval-rejected" },
    ]);
    const used = stored(request());
    await answer(used, [yes]);
    await used.consume("pd1.token");
    expect(await answer(used, [yes])).toMatchObject([
      { cause: "approval-consumed" },
    ]);
    const late = stored(
      request({ expiresAt: new Date(Date.now() - 1000).toISOString() }),
    );
    expect(await answer(late, [yes])).toMatchObject([
      { cause: "approval-expired" },
    ]);
  });

  it("does not resume a call the user cancelled, even when it was approved", async () => {
    const store = stored(request());
    await answer(store, [yes]);
    expect(
      await answer(store, [{ interruptId: "apr_1", status: "cancelled" }]),
    ).toStrictEqual([{ interruptId: "apr_1", status: "abandoned" }]);
  });

  describe("when the user says no to an approved request", () => {
    const no = { ...yes, payload: { approved: false } };
    const byCfo = {
      status: "approved",
      by: { principal: { id: "u_cfo", roles: [] }, context: {} },
    } as const;
    const refused = [
      { interruptId: "apr_1", status: "refused", cause: "approval-rejected" },
    ];

    it.each([
      ["a plain no", [no]],
      [
        "a no with an oversized note",
        [{ ...yes, payload: { approved: false, note: "x".repeat(2001) } }],
      ],
      ["a yes and then a no", [yes, no]],
      ["a no and then a yes", [no, yes]],
      ["a yes and a cancellation", [yes, { ...no, status: "cancelled" }]],
      [
        "a no after a hundred other entries",
        [
          ...Array.from({ length: 100 }, (_, index) => ({
            ...yes,
            interruptId: `apr_x${String(index)}`,
          })),
          no,
        ],
      ],
    ])("refuses after %s", async (_name, resume) => {
      const store = stored(request(needsCfo));
      await store.resolve("pd1.token", byCfo);
      expect(
        await answer(store, resume, { interruptIds: ["apr_1"] }),
      ).toStrictEqual(refused);
    });

    it("refuses when the approval lands between the read and the resolve", async () => {
      for (const overrides of [{}, needsCfo]) {
        const store = stored(request(overrides));
        const racing: ApprovalStore = {
          ...store,
          // The first read of a round still says pending.
          getById: async (id) => {
            const before = (await store.getById?.(id)) ?? null;
            await store.resolve("pd1.token", {
              ...byCfo,
              ...(overrides === needsCfo ? {} : { by: ada }),
            });
            return before;
          },
        };
        expect(await answer(racing, [no])).toStrictEqual(refused);
        expect(await store.get("pd1.token")).toMatchObject({
          status: "approved",
        });
      }
    });
  });

  it("hands back the token once another person approved", async () => {
    const store = stored(request(needsCfo));
    await store.resolve("pd1.token", {
      status: "approved",
      by: { principal: { id: "u_cfo", roles: [] }, context: {} },
    });
    expect(
      await answer(store, [{ interruptId: "apr_1", status: "resolved" }]),
    ).toStrictEqual([
      { interruptId: "apr_1", status: "approved", token: "pd1.token" },
    ]);
  });

  it("lets a store failure reach the caller", async () => {
    const store = stored(request());
    const failing: ApprovalStore = {
      ...store,
      resolve: () => Promise.reject(new Error("store is down")),
    };
    await expect(answer(failing, [yes])).rejects.toThrow("store is down");
  });
});

describe(approvalInterrupt, () => {
  it("never carries the resume token", () => {
    expect(JSON.stringify(approvalInterrupt(request()))).not.toContain(
      "pd1.token",
    );
  });

  it("asks for an answer only when the requester may confirm", () => {
    expect(approvalInterrupt(request())).toHaveProperty("responseSchema");
    expect(approvalInterrupt(request(needsCfo))).not.toHaveProperty(
      "responseSchema",
    );
  });

  it("refuses a request that is already resolved", () => {
    expect(() => approvalInterrupt(request({ status: "approved" }))).toThrow(
      TypeError,
    );
  });
});

describe(interruptedRun, () => {
  it("refuses a run without interrupts and merges two calls that wait for one approval", () => {
    const run = { threadId: "t1", runId: "r1" };
    expect(() => interruptedRun(run, [])).toThrow(TypeError);
    const interrupt = approvalInterrupt(request(), { toolCallId: "call-1" });
    expect(
      interruptedRun(run, [
        interrupt,
        approvalInterrupt(request(), { toolCallId: "call-2" }),
      ]).outcome.interrupts,
    ).toStrictEqual([interrupt]);
  });
});
