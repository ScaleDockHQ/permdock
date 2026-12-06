import { describe, expect, it, vi } from "vitest";

import type { SourceContext } from "../../src/index.ts";

import { createPermDock } from "../../src/next/index.ts";
import { memberUser, policy } from "../fixtures/quick-start.ts";

const render = vi.hoisted(() => ({ signal: new AbortController().signal }));

vi.mock(import("react"), async (original) => ({
  ...(await original()),
  cacheSignal: () => render.signal,
}));

describe("permdock/next render signal", () => {
  it("passes React's cacheSignal() to the membership source", async () => {
    const seen: (AbortSignal | undefined)[] = [];
    const { getPermDock } = createPermDock(policy, {
      subject: () => memberUser,
      memberships: {
        membershipsFor(_principal, context: SourceContext) {
          seen.push(context.signal);
          return [];
        },
      },
    });
    await getPermDock();
    expect(seen).toStrictEqual([render.signal]);
  });
});
