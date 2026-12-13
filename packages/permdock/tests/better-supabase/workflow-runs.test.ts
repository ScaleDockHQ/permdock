import { describe, expect, it } from "vitest";

import type { BlockWorkflowRun } from "../../src/better-supabase/index.ts";

import { blockRunSource } from "../../src/better-supabase/index.ts";

function runsOf(rows: readonly BlockWorkflowRun[], fail = false) {
  return {
    get: (run: string) =>
      Promise.resolve(
        fail
          ? { ok: false as const, error: new Error("down") }
          : { ok: true as const, data: rows.find((row) => row.id === run) },
      ),
  };
}

const run = (over: Partial<BlockWorkflowRun> = {}): BlockWorkflowRun => ({
  id: "run_1",
  status: "running",
  tenant: "o_1",
  cancelRequestedAt: undefined,
  ...over,
});

describe(blockRunSource, () => {
  it("is live for a queued, running or waiting run of the ticket's tenant", async () => {
    for (const status of ["queued", "running", "waiting"]) {
      const source = blockRunSource(runsOf([run({ status })]));
      await expect(source.live("run_1", { tenant: "o_1" })).resolves.toBe(true);
    }
  });

  it("is not live for an ended run, a requested cancel, another tenant or a missing run", async () => {
    for (const status of [
      "completed",
      "failed",
      "cancelled",
      "cancel_requested",
    ]) {
      const source = blockRunSource(runsOf([run({ status })]));
      await expect(source.live("run_1", { tenant: "o_1" })).resolves.toBe(
        false,
      );
    }
    const cancelling = blockRunSource(
      runsOf([
        run({ cancelRequestedAt: { toJSON: () => "2026-12-13T00:00:00Z" } }),
      ]),
    );
    await expect(cancelling.live("run_1", { tenant: "o_1" })).resolves.toBe(
      false,
    );
    const source = blockRunSource(runsOf([run()]));
    await expect(source.live("run_1", { tenant: "o_2" })).resolves.toBe(false);
    await expect(source.live("run_1")).resolves.toBe(false);
    await expect(source.live("run_2", { tenant: "o_1" })).resolves.toBe(false);
  });

  it("is not live when the read fails", async () => {
    const source = blockRunSource(runsOf([run()], true));
    await expect(source.live("run_1", { tenant: "o_1" })).resolves.toBe(false);
  });

  it("matches a tenantless run only without a tenant", async () => {
    const source = blockRunSource(runsOf([run({ tenant: undefined })]));
    await expect(source.live("run_1")).resolves.toBe(true);
    await expect(source.live("run_1", { tenant: "o_1" })).resolves.toBe(false);
  });
});
