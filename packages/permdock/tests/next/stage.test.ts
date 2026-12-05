import * as nextCache from "next/cache.js";
import { redirect } from "next/navigation";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createPermDock } from "../../src/next/index.ts";
import {
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

vi.mock(import("next/cache.js"), async (original) => ({
  ...(await original()),
  navigation: vi.fn<() => Promise<void>>(),
  prefetch: vi.fn<() => Promise<void>>(),
}));

/** A factory whose subject resolver records when it ran. */
function recording(order: string[]) {
  return createPermDock(policy, {
    subject: () => {
      order.push("subject");
      return memberUser;
    },
  });
}

function stageMock(name: "navigation" | "prefetch", order: string[]): void {
  vi.mocked(nextCache[name]).mockImplementation(async () => {
    await Promise.resolve();
    order.push(name);
  });
}

describe("permdock/next stage", () => {
  afterEach(() => {
    vi.mocked(nextCache.navigation).mockReset();
    vi.mocked(nextCache.prefetch).mockReset();
  });

  it("awaits navigation() before it resolves the subject", async () => {
    const order: string[] = [];
    stageMock("navigation", order);
    const { getPermDock } = recording(order);
    const permdock = await getPermDock({ stage: "navigation" });
    expect(permdock.can(permissions.post.update, ownPost)).toBe(true);
    expect(order).toStrictEqual(["navigation", "subject"]);
    expect(nextCache.prefetch).not.toHaveBeenCalled();
  });

  it("awaits prefetch() for stage prefetch, in requirePermission and getPermissions too", async () => {
    const order: string[] = [];
    stageMock("prefetch", order);
    const { getPermissions, requirePermission } = recording(order);
    const decision = await requirePermission(permissions.post.update, ownPost, {
      stage: "prefetch",
    });
    expect(decision.outcome).toBe("granted");
    expect(order).toStrictEqual(["prefetch", "subject"]);
    const states = await getPermissions(
      { read: [permissions.post.read] },
      { stage: "prefetch" },
    );
    expect(states.read.allowed).toBe(true);
    expect(nextCache.prefetch).toHaveBeenCalledTimes(2);
    expect(nextCache.navigation).not.toHaveBeenCalled();
  });

  it("awaits neither without a stage", async () => {
    const { getPermDock } = recording([]);
    await getPermDock();
    expect(nextCache.prefetch).not.toHaveBeenCalled();
    expect(nextCache.navigation).not.toHaveBeenCalled();
  });

  it("names the limit when the stage function throws, as inside a cached scope", async () => {
    const thrown = new Error("Route /x used `navigation()` inside `use cache`");
    vi.mocked(nextCache.navigation).mockImplementation(() => {
      throw thrown;
    });
    const order: string[] = [];
    const { getPermDock, getPermission } = recording(order);
    const error: unknown = await getPermDock({ stage: "navigation" }).catch(
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(Error);
    expect(error).toMatchObject({
      message: expect.stringContaining("stage: 'navigation'"),
      cause: thrown,
    });
    expect(order).toStrictEqual([]);
    const state = await getPermission(permissions.post.update, ownPost, {
      stage: "navigation",
    });
    expect(state.allowed).toBe(false);
  });

  it("lets a Next.js interrupt from the stage function through unchanged", async () => {
    const interrupt: unknown = (() => {
      try {
        return redirect("/login");
      } catch (error) {
        return error;
      }
    })();
    vi.mocked(nextCache.prefetch).mockImplementation(() => {
      throw interrupt;
    });
    const { getPermDock } = recording([]);
    await expect(getPermDock({ stage: "prefetch" })).rejects.toBe(interrupt);
  });
});
