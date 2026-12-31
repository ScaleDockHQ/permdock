import { describe, expect, it } from "vitest";

import { getPermDockSync } from "../../src/core/permdock.ts";
import { memoryDecisionSink } from "../../src/core/sink.ts";
import {
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

describe("DecisionEvent.durationMs", () => {
  it("records a non-negative durationMs on granted, denied, and filter decision events", () => {
    const sink = memoryDecisionSink();
    const permdock = getPermDockSync(policy, memberUser, { sink });

    expect(permdock.can(permissions.post.read, ownPost)).toBe(true);
    expect(permdock.decide(permissions.post.update, otherPost).outcome).toBe(
      "denied",
    );
    expect(
      permdock.filter(permissions.post.update, [ownPost, otherPost]),
    ).toHaveLength(1);

    const decisions = sink
      .events()
      .filter((event) => event.type === "decision");
    expect(decisions).toHaveLength(3);
    for (const event of decisions) {
      expect(event.durationMs).toBeTypeOf("number");
      expect(Number.isFinite(event.durationMs)).toBe(true);
      expect(event.durationMs).toBeGreaterThanOrEqual(0);
    }
  });

  it("records durationMs on boundary validation denials", () => {
    const sink = memoryDecisionSink();
    const permdock = getPermDockSync(policy, memberUser, { sink });

    const decision = permdock.decide(permissions.post.read, ownPost, {
      now: { epochMilliseconds: Number.NaN },
    });

    expect(decision.outcome).toBe("denied");
    const decisions = sink
      .events()
      .filter((event) => event.type === "decision");
    expect(decisions).toHaveLength(1);
    expect(decisions[0]?.durationMs).toBeTypeOf("number");
    expect(decisions[0]?.durationMs).toBeGreaterThanOrEqual(0);
  });
});
