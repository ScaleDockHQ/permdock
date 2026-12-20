import type { Client } from "pg";

import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { Pool } from "pg";
import { beforeAll, describe, expect, it } from "vitest";

import type { Dataset } from "./fixtures/scale/item-seed.ts";

import { AUTH, ROLES } from "../src/support/declarative-fixtures.ts";
import { startPostgres17 } from "../src/support/postgres-17.ts";
import { testerUri } from "../src/support/postgres.ts";
import { generated } from "../src/support/rls.ts";
import {
  ITEM_TABLES,
  caller,
  datasets,
  item,
  itemSeed,
  org,
  outsider,
} from "./fixtures/scale/item-seed.ts";
import { CALLER_TENANTS } from "./fixtures/scale/scale-seed.ts";
import { TENANTS } from "./fixtures/scale/tiers.ts";
import {
  MIXED,
  authenticated,
  percentiles,
  request,
  trial,
} from "./item-workload.ts";

const RESULTS = join(import.meta.dirname, "../tmp/item-scale");
const ENABLED = process.env["PERMDOCK_SCALE"] === "items";
const TIMEOUT = 15_000;
const WORKERS = [1, 4, 16, 32];

describe("item scale matrix", () => {
  it("selects only the six full datasets unless a tier is requested", () => {
    expect(
      datasets().map(({ rows, tenants }) => [rows, tenants]),
    ).toStrictEqual(
      [100_000, 1_000_000, 10_000_000].flatMap((rows) => [
        [rows, 1],
        [rows, 1000],
      ]),
    );
    expect(() => datasets("10m")).toThrow("Unknown item tier");
  });

  it("reports nearest-rank latency and no percentiles for a failed trial", () => {
    expect(percentiles([])).toBeNull();
    expect(
      percentiles(Array.from({ length: 100 }, (_, i) => 100 - i)),
    ).toStrictEqual({ p50: 50, p95: 95, p99: 99 });
  });

  it("checks the last page inside one tenant without admitting a neighbour's rows", () => {
    for (const data of datasets("10M")) {
      const tenant = data.tenants - 1;
      const page = request(data, "deep", tenant, 0);
      const rows = Array.from({ length: 50 }, (_, i) => ({
        id: item(tenant, data.rows / data.tenants - 50 + i, data),
        orgId: org(tenant),
      }));
      expect(page.valid(rows)).toBe(true);
      expect(
        page.valid(rows.map((row) => ({ ...row, orgId: org(tenant + 1) }))),
      ).toBe(false);
    }
  });
});

async function policies(): Promise<string> {
  // Keep the CLI's project cache inside ignored test output.
  const cwd = mkdtempSync(join(RESULTS, "project-"));
  try {
    for (const name of ["project", "items"]) {
      cpSync(
        join(import.meta.dirname, "fixtures/scale", name),
        join(cwd, name),
        { recursive: true },
      );
    }
    const parts = ["helpers", "seeds", "policies", "hook"];
    return (
      await generated(
        [
          "rls",
          "generate",
          "--target",
          "sql",
          "--schemas",
          "migrations",
          "--split",
          parts.join(","),
          "--out",
          "{dir}/{part}.sql",
        ],
        parts.map((part) => `${part}.sql`),
        { cwd: join(cwd, "items") },
      )
    ).join("\n");
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

async function seed(admin: Client, data: Dataset, sql: string) {
  const deadline = performance.now() + 10 * 60_000;
  await admin.query(`${ROLES}
    create role tester login password 'tester' nosuperuser nobypassrls;
    grant authenticated to tester;
    ${AUTH}
    grant usage on schema auth to authenticated;
    ${ITEM_TABLES}
    ${sql}`);
  for (const batch of itemSeed(data)) {
    if (performance.now() > deadline)
      throw new Error("Seed exceeded 10 minutes.");
    await admin.query(batch);
  }
  const counts = (
    await admin.query(`
    select sum(n)::int as items, count(*)::int as tenants,
      min(n)::int as min_items, max(n)::int as max_items,
      (select count(*)::int from storage.objects) as objects,
      (select count(*)::int from public.organization_members) as memberships,
      (select count(*)::int from permdock.custom_role_permissions) as grants
    from (select count(*) n from public.item group by "orgId") spread`)
  ).rows[0];
  expect(counts).toStrictEqual({
    items: data.rows,
    tenants: data.tenants,
    min_items: data.rows / data.tenants,
    max_items: data.rows / data.tenants,
    objects: data.objects,
    memberships: TENANTS * CALLER_TENANTS,
    grants: TENANTS * data.rolesPerTenant * 2,
  });
  const sizes = await admin.query(`
    select relname, pg_table_size(oid)::float8 as table_bytes,
           pg_indexes_size(oid)::float8 as index_bytes, pg_total_relation_size(oid)::float8 as total_bytes
    from pg_class where oid in ('public.item'::regclass, 'storage.objects'::regclass,
      'public.organization_members'::regclass, 'permdock.custom_role_permissions'::regclass,
      'permdock.custom_role_compiled'::regclass) order by relname`);
  const settings = await admin.query(`
    select version(), current_setting('shared_buffers') as shared_buffers,
           current_setting('work_mem') as work_mem, current_setting('fsync') as fsync,
           pg_database_size(current_database())::float8 as database_bytes`);
  return { counts, sizes: sizes.rows, postgres: settings.rows[0] };
}

async function preflight(pool: Pool, data: Dataset) {
  const plans: Record<string, unknown> = {};
  await authenticated(pool, caller(0), async (client) => {
    const identity = await client.query(`
      select current_user, row_security_active('public.item') as items,
        row_security_active('storage.objects') as objects`);
    expect(identity.rows).toStrictEqual([
      { current_user: "authenticated", items: true, objects: true },
    ]);
    for (const shape of MIXED) {
      const { sql, values, valid } = request(data, shape, 0, 0);
      const result = await client.query(sql, values);
      expect({ shape, valid: valid(result.rows) }).toStrictEqual({
        shape,
        valid: true,
      });
      const explanation = await client.query(
        `explain (analyze, buffers, format json) ${sql}`,
        values,
      );
      const plan = explanation.rows[0]["QUERY PLAN"];
      expect(plan[0].Plan).toHaveProperty("Shared Hit Blocks");
      plans[shape] = plan;
    }
  });
  for (const user of [outsider, caller(TENANTS - 1)]) {
    await authenticated(pool, user, async (client) => {
      for (const shape of ["detail", "storage", "update"] as const) {
        const { sql, values } = request(data, shape, 0, 0);
        const result = await client.query(sql, values);
        expect(result.rowCount).toBe(
          user === outsider || shape === "update" ? 0 : 1,
        );
      }
    });
  }
  return plans;
}

async function benchmark(data: Dataset, sql: string) {
  const path = join(RESULTS, `${data.tier}-${data.layout}.json`);
  const trials: Awaited<ReturnType<typeof trial>>[] = [];
  const report: Record<string, unknown> = {
    recordedAt: Temporal.Now.instant().toString(),
    commit: execFileSync("git", ["rev-parse", "HEAD"], {
      encoding: "utf8",
    }).trim(),
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    data,
    statementTimeoutMs: TIMEOUT,
    poolMax: 32,
    trials,
    complete: false,
  };
  const flush = () => {
    writeFileSync(`${path}.tmp`, `${JSON.stringify(report, null, 2)}\n`);
    renameSync(`${path}.tmp`, path);
  };
  flush();
  const db = await startPostgres17();
  const admin = new Pool({
    connectionString: db.url,
    connectionTimeoutMillis: TIMEOUT,
    statement_timeout: 300_000,
    query_timeout: 310_000,
  });
  const pool = new Pool({
    connectionString: testerUri(db.url),
    max: 32,
    connectionTimeoutMillis: TIMEOUT,
    statement_timeout: TIMEOUT,
    query_timeout: TIMEOUT + 5000,
  });
  try {
    expect(["127.0.0.1", "localhost", "[::1]"]).toContain(
      new URL(db.url).hostname,
    );
    const started = performance.now();
    const client = await admin.connect();
    try {
      report["database"] = await seed(client, data, sql);
    } finally {
      client.release();
    }
    report["seedMs"] = performance.now() - started;
    report["plans"] = await preflight(pool, data);
    flush();
    for (const concurrency of WORKERS) {
      const warm = await trial(pool, data, concurrency, false, 0);
      expect(warm.errors).toStrictEqual([]);
      for (const mixed of [false, true]) {
        for (let run = 1; run <= 3; run += 1) {
          const result = await trial(pool, data, concurrency, mixed, run);
          trials.push(result);
          flush();
          expect(result.errors).toStrictEqual([]);
          expect(result.successes).toBe(result.target);
        }
      }
    }
    report["complete"] = true;
  } catch (error) {
    report["error"] = String(error).slice(0, 500);
    throw error;
  } finally {
    try {
      flush();
      await Promise.all([pool.end(), admin.end()]);
    } finally {
      await db.stop();
    }
  }
}

if (ENABLED) {
  describe("generated item policies", { concurrent: false }, () => {
    mkdirSync(RESULTS, { recursive: true });
    const selected = datasets(process.env["PERMDOCK_SCALE_TIER"]);
    let sql: string;
    beforeAll(async () => {
      sql = await policies();
    });

    it.each(selected)(
      "benchmarks $tier protected items, $layout",
      async (data) => {
        await benchmark(data, sql);
      },
      45 * 60_000,
    );
  });
}
