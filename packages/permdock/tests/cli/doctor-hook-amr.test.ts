import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import type { SqlClient } from "../../src/cli/pg.ts";

import { runDoctor } from "../../src/cli/doctor/doctor.ts";
import { tableMembershipSource } from "../../src/supabase/index.ts";

const memberships = [tableMembershipSource({ table: "memberships" })];
const io = { stdout: () => undefined, stderr: () => undefined };
const NOW = new Date("2026-10-29T12:00:00Z");
const temps: string[] = [];

function database(amr: unknown): () => Promise<SqlClient> {
  return () =>
    Promise.resolve({
      query: (sql: string, values: unknown[]) => {
        if (!sql.startsWith("select")) {
          return Promise.resolve({ rows: [] });
        }
        const event: unknown = JSON.parse(String(values[0]));
        const claims =
          typeof event === "object" &&
          event !== null &&
          "claims" in event &&
          typeof event.claims === "object"
            ? event.claims
            : {};
        return Promise.resolve({
          rows: [{ event: { claims: { ...claims, amr } } }],
        });
      },
      end: () => Promise.resolve(),
    });
}

async function pd167(amr: unknown) {
  const cwd = mkdtempSync(join(tmpdir(), "permdock-pd167-"));
  temps.push(cwd);
  return runDoctor({
    cwd,
    config: { supabase: { hook: { memberships } } },
    only: ["pd167"],
    json: false,
    fix: false,
    strict: false,
    color: false,
    now: NOW,
    io,
    db: "postgres://test",
    connect: database(amr),
  });
}

describe("PD167", () => {
  afterAll(() => {
    for (const dir of temps) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("passes a hook that keeps each amr timestamp", async () => {
    const result = await pd167([
      { method: "password", timestamp: 1_000_000_000 },
    ]);
    expect(result.findings).toStrictEqual([]);
  });

  it("warns about a hook that returns amr as strings", async () => {
    const result = await pd167(["password"]);
    expect(result.findings?.map((finding) => finding.code)).toStrictEqual([
      "PD167",
    ]);
  });
});
