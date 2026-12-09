import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { getPermDock } from "permdock";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import {
  permissions,
  policy,
  relations,
  rows,
  schemaSql,
  seedSql,
  users,
} from "../fixtures/asset-history/policy.ts";
import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate, visibleIds } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/asset-history");

const ROLES = `
create role authenticated nologin;
create role anon nologin;
grant authenticated, anon to tester;
grant usage on schema public to authenticated, anon;
`;

const actions = {
  read: permissions.workOrder.read,
  update: permissions.workOrder.update,
} as const;

async function inProcess(
  sub: string,
  action: keyof typeof actions,
): Promise<readonly string[]> {
  const permdock = await getPermDock(policy, { id: sub }, { relations });
  return rows.workOrder
    .filter((row) => permdock.can(actions[action], row))
    .map((row) => row.id)
    .toSorted();
}

describe("relation(..., { at }) in RLS: ownership windows on the row's instant", () => {
  let db: Postgres | undefined;
  const dir = mkdtempSync(join(tmpdir(), "permdock-asset-history-"));
  const out = join(dir, "asset-history.sql");

  beforeAll(async () => {
    const generated = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    db = await startPostgres([
      ROLES,
      schemaSql,
      readFileSync(out, "utf8"),
      seedSql,
    ]);
  }, 180_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  it("shows each subject exactly the work orders can() allows", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const mismatches: string[] = [];
    const seen: Record<string, readonly string[]> = {};
    for (const sub of users) {
      const got = await visibleIds(
        db,
        { role: "authenticated", settings: { "app.user_id": sub } },
        `select id from public."workOrder" order by id`,
      );
      const want = await inProcess(sub, "read");
      seen[sub] = got;
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        mismatches.push(
          `${sub}: rls [${got.join(",")}] can [${want.join(",")}]`,
        );
      }
    }
    expect(mismatches).toStrictEqual([]);
    expect(seen).toStrictEqual({
      fiona: ["w-2024"],
      felix: ["w-2025", "w-handover"],
      mia: ["w-mower"],
      nobody: [],
    });
  });

  it("keeps the current owner for a grant without at", async () => {
    expect(await inProcess("fiona", "update")).toStrictEqual([]);
    expect(await inProcess("felix", "update")).toStrictEqual([
      "w-2023",
      "w-2024",
      "w-2025",
      "w-handover",
      "w-undated",
    ]);
  });
});
