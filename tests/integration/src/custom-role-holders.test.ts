import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import {
  editRole,
  HOLDERS,
  renameKey,
  startEditHolders,
  startRenameHolders,
} from "../fixtures/custom-role-holders/holders.ts";
import { defined } from "./support/defined.ts";

describe(`a custom role edited while ${String(HOLDERS)} users hold it`, () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    db = await startEditHolders();
  }, 300_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("sends one message for the tenant and none per holder", async () => {
    const admin = defined(db).admin;
    await admin.query("truncate realtime.sent");
    await editRole(admin);
    const sent = await admin.query<{ topic: string; n: string }>(
      "select topic, count(*)::text as n from realtime.sent group by 1 order by 1",
    );
    expect(sent.rows.every((row) => row.topic === "authz-tenant:T")).toBe(true);
    expect(
      sent.rows.reduce((sum, row) => sum + Number(row.n), 0),
    ).toBeLessThanOrEqual(2);
    expect(
      Number(
        (
          await admin.query<{ n: string }>(
            "select count(*)::text as n from permdock.permdock_authz_version",
          )
        ).rows[0]?.n,
      ),
    ).toBe(0);
  });
});

describe(`a role key renamed while ${String(HOLDERS)} users hold it`, () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    db = await startRenameHolders();
  }, 300_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("bumps every holder once in one statement", async () => {
    const admin = defined(db).admin;
    await admin.query("delete from permdock.permdock_authz_version");
    await admin.query("truncate realtime.sent");
    await renameKey(admin);
    const versions = await admin.query<{
      n: string;
      low: string;
      high: string;
    }>(
      "select count(*)::text as n, min(version)::text as low, max(version)::text as high from permdock.permdock_authz_version",
    );
    const sent = await admin.query<{ n: string }>(
      "select count(*)::text as n from realtime.sent",
    );
    expect(versions.rows[0]).toStrictEqual({
      n: String(HOLDERS),
      low: "1",
      high: "1",
    });
    expect(Number(sent.rows[0]?.n)).toBe(2 * HOLDERS);
  });
});
