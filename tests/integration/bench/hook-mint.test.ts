import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "../src/support/postgres.ts";

import { mint, seed, SETUP } from "../fixtures/hook-token-shape/hook-setup.ts";
import { startPostgres } from "../src/support/postgres.ts";
import { generated } from "../src/support/rls.ts";
import { timing } from "./timing.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/hook-token-shape");

describe("the time the hook takes to mint a token", () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    const [helpers, hook] = await generated(
      [
        "rls",
        "generate",
        "--target",
        "sql",
        "--schemas",
        "migrations",
        "--split",
        "helpers,hook",
        "--out",
        "{dir}/{part}.sql",
      ],
      ["helpers.sql", "hook.sql"],
      { cwd: FIXTURE },
    );
    db = await startPostgres([SETUP, helpers ?? "", hook ?? ""]);
  }, 180_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("mints the token of a user with 500 memberships and 20 roles each in the time of an indexed read", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    await seed(db, 500, 20);
    await db.admin.query("analyze");
    const timings: number[] = [];
    for (let run = 0; run < 7; run += 1) {
      const started = performance.now();
      await mint(db, "org-0001");
      timings.push(performance.now() - started);
    }
    timings.sort((a, b) => a - b);
    const median = timings[3] ?? Number.NaN;
    process.stdout.write(
      `HOOK-BENCH memberships=500 roles=20 rows=10000 median_ms=${median.toFixed(1)} max_ms=${(timings[6] ?? 0).toFixed(1)}\n`,
    );
    // 400 ms stays under the 2 s hook limit, with room for a loaded machine.
    timing("hook median", () => {
      expect(median).toBeLessThan(400);
    });
    // A Postgres hook has 2 s, and an error is not retried:
    // https://supabase.com/docs/guides/auth/auth-hooks
    timing("hook slowest run", () => {
      expect(timings[6] ?? Number.NaN).toBeLessThan(2000);
    });
  });
});
