import { parentPort, workerData } from "node:worker_threads";

import { isRecord } from "../../core/compact.ts";
import { analyzeTopo } from "./pg-topo-facts.ts";

/**
 * Runs pg-topo's `analyzeAndSort` for PD125 off the main thread and posts the
 * facts back, or `null` when the app does not install pg-topo.
 */
async function main(): Promise<void> {
  const data: unknown = workerData;
  if (
    !isRecord(data) ||
    typeof data["cwd"] !== "string" ||
    !Array.isArray(data["texts"])
  ) {
    throw new TypeError("pg-topo worker: expected { cwd, texts }");
  }
  if (parentPort === null) {
    throw new TypeError("pg-topo worker: started outside a worker thread");
  }
  const texts = data["texts"].map(String);
  const facts = await analyzeTopo(data["cwd"], texts);
  // oxlint-disable-next-line unicorn/require-post-message-target-origin -- a worker port has no origin; the transfer list is the second argument
  parentPort.postMessage(facts ?? null);
}

await main();
