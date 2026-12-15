import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "../src/support/postgres.ts";

import {
  editRole,
  HOLDERS,
  renameKey,
  startEditHolders,
  startRenameHolders,
} from "../fixtures/custom-role-holders/holders.ts";
import { defined } from "../src/support/defined.ts";
import { timing } from "./timing.ts";

/**
 * The speed of the statements `src/custom-role-holders.test.ts` checks for
 * effect.
 */
describe(`the time of a custom role edit with ${String(HOLDERS)} holders`, () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    db = await startEditHolders();
  }, 300_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("edits the role in under two seconds", async () => {
    const admin = defined(db).admin;
    await admin.query("truncate realtime.sent");
    const started = performance.now();
    await editRole(admin);
    const elapsed = performance.now() - started;
    process.stdout.write(
      `CUSTOM-ROLE-EDIT holders=${String(HOLDERS)} elapsed_ms=${elapsed.toFixed(1)}\n`,
    );
    timing("custom role edit", () => {
      expect(elapsed).toBeLessThan(2000);
    });
  });
});

describe(`the time of a role key rename with ${String(HOLDERS)} holders`, () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    db = await startRenameHolders();
  }, 300_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("renames the key in under thirty seconds", async () => {
    const admin = defined(db).admin;
    await admin.query("delete from permdock.permdock_authz_version");
    await admin.query("truncate realtime.sent");
    const started = performance.now();
    await renameKey(admin);
    const elapsed = performance.now() - started;
    process.stdout.write(
      `ROLE-KEY-RENAME holders=${String(HOLDERS)} elapsed_ms=${elapsed.toFixed(1)}\n`,
    );
    timing("role key rename", () => {
      expect(elapsed).toBeLessThan(30_000);
    });
  });
});
