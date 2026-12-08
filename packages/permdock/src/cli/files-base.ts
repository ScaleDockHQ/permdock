import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

// Small file helpers kept apart from the tree walks in `files.ts`: the
// in-memory RLS generator (`permdock/cli/rls-sql`) reaches these, and a bundler
// that traces `files.ts` would copy the whole project for its dynamic paths.

export function readJsonFile(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

/**
 * A temp name beside `path` that no other write in any process shares: the
 * process id and 48 random bits. Two writes of one target in one run stage
 * different files, and the module keeps no counter.
 */
export function tempPathFor(path: string): string {
  return `${path}.permdock-${String(process.pid)}-${randomBytes(6).toString("hex")}.tmp`;
}
