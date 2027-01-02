import { readFileSync, writeFileSync } from "node:fs";
import { localSnapshotManifest } from "permdock";

import { policy } from "../src/policy.ts";

/**
 * Writes what the browser needs to answer checks: role names, permissions and
 * portable conditions. `--check` fails when the file is out of date.
 */
const file = new URL("../src/permdock-manifest.json", import.meta.url);
const next = `${JSON.stringify(localSnapshotManifest(policy), null, 2)}\n`;

if (process.argv.includes("--check")) {
  if (readFileSync(file, "utf8") !== next) {
    process.stderr.write(
      "src/permdock-manifest.json is out of date; run pnpm gen\n",
    );
    process.exitCode = 1;
  }
} else {
  writeFileSync(file, next);
}
