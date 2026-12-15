// Preloaded into each measured `permdock` call by generate-perf.ts: writes this
// process's peak RSS and CPU time to descriptor 3, which the parent reads. The
// call's worker threads load it too, so only the main thread writes.
import { writeSync } from "node:fs";
import { isMainThread } from "node:worker_threads";

if (isMainThread) {
  process.on("exit", () => {
    writeSync(3, JSON.stringify(process.resourceUsage()));
  });
}
