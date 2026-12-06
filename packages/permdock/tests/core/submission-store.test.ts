import { describe, expect, it } from "vitest";

import { memorySubmissionStore } from "../../src/core/submission-store.ts";
import { testSubmissionStore } from "../../src/testing/index.ts";

describe(memorySubmissionStore, () => {
  testSubmissionStore(memorySubmissionStore());

  it("forgets a key once its time is up", async () => {
    let now = 0;
    const store = memorySubmissionStore({ ttlMs: 1000, now: () => now });
    await store.claim("k");
    now = 999;
    await expect(store.claim("k")).resolves.toStrictEqual({
      status: "running",
    });
    now = 1000;
    await expect(store.claim("k")).resolves.toStrictEqual({ status: "new" });
  });

  it("drops the oldest key past max", async () => {
    const store = memorySubmissionStore({ max: 2 });
    await store.claim("a");
    await store.claim("b");
    await store.claim("c");
    await expect(store.claim("a")).resolves.toStrictEqual({ status: "new" });
    await expect(store.claim("c")).resolves.toStrictEqual({
      status: "running",
    });
  });
});
