import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { gzipOverCeiling } from "./ceiling.ts";
import { bundleWithMeta, measureConsumers } from "./consumers.ts";

const baselinePath = join(
  dirname(fileURLToPath(import.meta.url)),
  "consumers.json",
);

describe("consumer bundles", () => {
  it("ships the snapshot decoder only when the consumer reads wire snapshots", async () => {
    const [server, reader] = await Promise.all([
      bundleWithMeta(`export { getPermDockSync } from "permdock";`),
      bundleWithMeta(`export { fromSnapshot } from "permdock";`),
    ]);
    const decoder = "has a cond that is not an index into conditions";
    const decodes = (file: Uint8Array) =>
      new TextDecoder().decode(file).includes(decoder);
    expect(reader.files.some(decodes)).toBe(true);
    expect(server.files.some(decodes)).toBe(false);
  });

  it("stay within 1% of the recorded min+gzip baseline", async () => {
    // SAFETY: the consumer baseline is written by write-baseline.ts in this shape
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as Record<
      string,
      number
    >;
    expect(gzipOverCeiling(await measureConsumers(), baseline).join("\n")).toBe(
      "",
    );
  });

  it("keep opt-in executors out of apps that do not use them", async () => {
    const sizes = await measureConsumers();
    expect(sizes["hono createPermDock + withOtel"]).toBeGreaterThan(
      (sizes["hono createPermDock"] ?? 0) + 1000,
    );
    expect(sizes["server createPermDock + webBotAuthVerifier"]).toBeGreaterThan(
      (sizes["server createPermDock"] ?? 0) + 1000,
    );
  });
});
