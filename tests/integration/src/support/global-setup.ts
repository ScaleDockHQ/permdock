import type { TestProject } from "vitest/node";

import { rmSync } from "node:fs";
import { dirname } from "node:path";

import { probeDatabase } from "./postgres-17.ts";

/**
 * Decides once per run how the suites start Postgres, so a machine with no way
 * to start it stops here with one message instead of failing every file.
 */
export default async function setup(project: TestProject): Promise<() => void> {
  const database = await probeDatabase();
  project.provide("database", database);
  if (database.native !== null) {
    process.stdout.write(
      `Native Postgres: ${database.native[16].bin} for the 16 image, ${database.native[17].bin} for the 17 image.\n`,
    );
  }
  if (!database.containers) {
    process.stdout.write(
      "No container runtime: the suites that need the supabase/postgres, OpenFGA or SpiceDB images skip.\n",
    );
  }
  return () => {
    for (const server of new Set(Object.values(database.native ?? {}))) {
      rmSync(dirname(server.template), { recursive: true, force: true });
    }
  };
}
