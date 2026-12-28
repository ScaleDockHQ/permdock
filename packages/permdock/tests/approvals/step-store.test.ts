import { describe, expect, it, vi } from "vitest";

import type { StepStore } from "../../src/approvals/index.ts";
import type { Decision } from "../../src/core/decision.ts";

import {
  memoryApprovalStore,
  memoryStepStore,
  resumeDecision,
} from "../../src/approvals/index.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { testStepStore } from "../../src/testing/index.ts";
import {
  adminUser,
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const approver = {
  principal: { id: adminUser.id, roles: adminUser.roles },
  context: {},
};

/** A member's delete of their own post, which needs an approval. */
function run(steps: StepStore = memoryStepStore()) {
  const store = memoryApprovalStore();
  const permdock = getPermDockSync(policy, memberUser);
  const resume = (step: string | undefined): Promise<Decision> => {
    const decision = permdock.decide(permissions.post.delete, ownPost);
    return resumeDecision({
      decision,
      permission: permissions.post.delete,
      subject: permdock.subject,
      store,
      resource: { type: "post", id: ownPost.id },
      adapter: "test",
      token:
        decision.outcome === "approval-required" ? decision.token : undefined,
      ...(step === undefined ? {} : { step: { store: steps, id: step } }),
    });
  };
  const token = (): string => {
    const decision = permdock.decide(permissions.post.delete, ownPost);
    if (decision.outcome !== "approval-required") {
      throw new Error("expected an approval requirement");
    }
    return decision.token;
  };
  const ask = async (): Promise<void> => {
    const decision = permdock.decide(permissions.post.delete, ownPost);
    await resumeDecision({
      decision,
      permission: permissions.post.delete,
      subject: permdock.subject,
      store,
      resource: { type: "post", id: ownPost.id },
      adapter: "test",
      token: undefined,
    });
  };
  const approve = async (): Promise<void> => {
    await ask();
    await store.resolve(token(), { status: "approved", by: approver });
  };
  return { store, resume, token, ask, approve };
}

function cause(decision: Decision): unknown {
  return decision.outcome === "denied"
    ? decision.denials[0]?.detail
    : decision.outcome;
}

describe(memoryStepStore, () => {
  testStepStore(memoryStepStore());

  it("drops its oldest claim past max", async () => {
    const steps = memoryStepStore({ max: 1 });
    await steps.claim("t1", "a");
    await steps.claim("t2", "a");
    expect((await steps.claim("t1", "b")).step).toBe("b");
  });
});

describe("resumeDecision with a step", () => {
  it("grants a repeat of the step that spent the approval, and spends it once", async () => {
    const { store, resume, token, approve } = run();
    await approve();
    expect((await resume("step-1")).outcome).toBe("granted");
    const { consumedAt } = (await store.get(token())) ?? {};
    expect(consumedAt).toStrictEqual(expect.any(String));
    expect((await resume("step-1")).outcome).toBe("granted");
    expect((await store.get(token()))?.consumedAt).toBe(consumedAt);
  });

  it("denies another step, and a call without a step, once the approval is spent", async () => {
    const { resume, approve } = run();
    await approve();
    expect((await resume("step-1")).outcome).toBe("granted");
    expect(cause(await resume("step-2"))).toBe("approval-consumed");
    expect(cause(await resume(undefined))).toBe("approval-consumed");
  });

  it("denies a step for an approval a call without a step spent", async () => {
    const { resume, approve } = run();
    await approve();
    expect((await resume(undefined)).outcome).toBe("granted");
    expect(cause(await resume("step-1"))).toBe("approval-consumed");
    expect(cause(await resume("step-1"))).toBe("approval-consumed");
  });

  it("claims nothing for a request that is pending or rejected", async () => {
    const steps = memoryStepStore();
    const { store, resume, token, ask } = run(steps);
    await ask();
    expect(cause(await resume("step-1"))).toBe("approval-pending");
    await store.resolve(token(), { status: "rejected", by: approver });
    expect(cause(await resume("step-1"))).toBe("approval-rejected");
    const { id } = (await store.get(token())) ?? {};
    expect((await steps.claim(String(id), "probe")).step).toBe("probe");
  });

  it("lets a later approval of the same call be spent by another step", async () => {
    const steps = memoryStepStore();
    const store = memoryApprovalStore();
    const permdock = getPermDockSync(policy, memberUser);
    const cycle = async (step: string): Promise<Decision> => {
      const decision = permdock.decide(permissions.post.delete, ownPost);
      if (decision.outcome !== "approval-required") {
        throw new Error("expected an approval requirement");
      }
      const input = {
        decision,
        permission: permissions.post.delete,
        subject: permdock.subject,
        store,
        resource: { type: "post", id: ownPost.id },
        adapter: "test",
      };
      await resumeDecision({ ...input, token: undefined });
      await store.resolve(decision.token, { status: "approved", by: approver });
      return resumeDecision({
        ...input,
        token: decision.token,
        step: { store: steps, id: step },
      });
    };
    vi.useFakeTimers();
    try {
      expect((await cycle("run-1:call-1")).outcome).toBe("granted");
      vi.advanceTimersByTime(2 * 60 * 60 * 1000);
      expect((await cycle("run-2:call-1")).outcome).toBe("granted");
    } finally {
      vi.useRealTimers();
    }
  });

  it("grants the call that spent the approval when settle fails, and denies its repeat", async () => {
    const inner = memoryStepStore();
    const steps: StepStore = {
      claim: (token, step) => inner.claim(token, step),
      settle: () => {
        throw new Error("store is down");
      },
    };
    const { store, resume, token, approve } = run(steps);
    await approve();
    expect((await resume("step-1")).outcome).toBe("granted");
    expect((await store.get(token()))?.consumedAt).toStrictEqual(
      expect.any(String),
    );
    expect(cause(await resume("step-1"))).toBe("approval-consumed");
  });

  it("denies when the step store throws on claim, and spends nothing", async () => {
    const steps: StepStore = {
      claim: () => {
        throw new Error("store is down");
      },
      settle: () => undefined,
    };
    const { store, resume, token, approve } = run(steps);
    await approve();
    expect(cause(await resume("step-1"))).toBe("approval-not-found");
    expect((await store.get(token()))?.consumedAt).toBeUndefined();
  });
});
