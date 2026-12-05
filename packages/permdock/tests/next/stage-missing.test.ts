import { describe, expect, it, vi } from "vitest";

import { createPermDock } from "../../src/next/index.ts";
import { memberUser, policy } from "../fixtures/quick-start.ts";

vi.mock(import("next/cache.js"), async (original) => ({
  ...(await original()),
  // SAFETY: Next.js 16.3 exports neither stage function; the types are 16.5's.
  navigation: undefined as never,
}));

describe("permdock/next stage on Next.js 16.3", () => {
  it("says which release added the stage function", async () => {
    const { getPermDock } = createPermDock(policy, {
      subject: () => memberUser,
    });
    await expect(getPermDock({ stage: "navigation" })).rejects.toThrow(
      "which Next.js 16.4 added",
    );
  });
});
