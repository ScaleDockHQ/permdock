import { describe, expect, it } from "vitest";

import type { MembershipSource, SourceContext } from "../../src/index.ts";

import { getPermDock } from "../../src/index.ts";
import { memberUser, policy } from "../fixtures/quick-start.ts";

function recordingSource(seen: (AbortSignal | undefined)[]): MembershipSource {
  return {
    membershipsFor(_principal, context: SourceContext) {
      seen.push(context.signal);
      return [];
    },
  };
}

describe("signal option", () => {
  it("reaches the membership source as context.signal", async () => {
    const seen: (AbortSignal | undefined)[] = [];
    const controller = new AbortController();
    await getPermDock(policy, memberUser, {
      memberships: recordingSource(seen),
      signal: controller.signal,
    });
    expect(seen).toStrictEqual([controller.signal]);
  });

  it("leaves context.signal out without the option", async () => {
    const seen: (AbortSignal | undefined)[] = [];
    await getPermDock(policy, memberUser, {
      memberships: recordingSource(seen),
    });
    expect(seen).toStrictEqual([undefined]);
  });

  it("builds the instance without memberships when the source rejects on the abort", async () => {
    const controller = new AbortController();
    controller.abort();
    const permdock = await getPermDock(policy, memberUser, {
      signal: controller.signal,
      memberships: {
        membershipsFor(_principal, context) {
          return Promise.reject(
            new Error("aborted", { cause: context.signal?.reason }),
          );
        },
      },
    });
    expect(permdock.subject.principal?.memberships ?? []).toStrictEqual([]);
  });
});
