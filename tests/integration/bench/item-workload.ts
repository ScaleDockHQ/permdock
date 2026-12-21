import type { Pool, PoolClient } from "pg";

import { Buffer } from "node:buffer";

import type { Dataset } from "./fixtures/scale/item-seed.ts";

import { caller, item, org } from "./fixtures/scale/item-seed.ts";
import { CALLER_TENANTS } from "./fixtures/scale/scale-seed.ts";
import { TENANTS } from "./fixtures/scale/tiers.ts";

const READS = [
  "first",
  "deep",
  "detail",
  "storage",
  "storageList",
  "memberships",
  "customRole",
  "subject",
  "tenantSubject",
] as const;
export const MIXED = [...READS, "update"] as const;
type Shape = (typeof MIXED)[number];
type Row = Record<string, unknown>;
type Request = {
  sql: string;
  values: string[];
  valid: (rows: Row[]) => boolean;
};

export function request(
  data: Dataset,
  shape: Shape,
  tenant: number,
  sequence: number,
): Request {
  const organisation = org(tenant);
  const count = data.rows / data.tenants;
  const id = item(tenant, (sequence * 7919) % count, data);
  const lastPage = Math.min(50, Math.floor(count / 2));
  const columns = 'id, "orgId", title, revision';
  switch (shape) {
    case "first":
    case "deep": {
      const start = shape === "first" ? 0 : count - lastPage;
      return {
        sql: `select ${columns} from public.item where "orgId" = $1
              ${start === 0 ? "" : "and id > $2"} order by id limit 50`,
        values:
          start === 0
            ? [organisation]
            : [organisation, item(tenant, start - 1, data)],
        valid: (rows) =>
          rows.length === Math.min(count - start, 50) &&
          rows.every(
            (row, i) =>
              row["orgId"] === organisation &&
              row["id"] === item(tenant, start + i, data),
          ),
      };
    }
    case "detail":
    case "update":
      return {
        sql:
          shape === "detail"
            ? `select ${columns} from public.item where id = $1`
            : `update public.item set revision = revision + 1 where id = $1 returning ${columns}`,
        values: [id],
        valid: (rows) =>
          rows.length === 1 &&
          rows[0]?.["id"] === id &&
          rows[0]["orgId"] === organisation &&
          (shape !== "update" || Number(rows[0]["revision"]) > 0),
      };
    case "storage": {
      const name = `${organisation}/${tenant + (sequence % (data.objects / data.tenants)) * data.tenants}.bin`;
      return {
        sql: `select name, owner from storage.objects
              where bucket_id = 'files' and name collate "C" = $1`,
        values: [name],
        valid: (rows) => rows.length === 1 && rows[0]?.["name"] === name,
      };
    }
    case "storageList":
      // RLS can keep LIKE out of the index condition. In C order '0'
      // immediately follows '/', so these bounds cover the entire folder.
      return {
        sql: `select name, owner from storage.objects
              where bucket_id = 'files'
                and name collate "C" >= ($1 || '/')
                and name collate "C" < ($1 || '0')
                and name collate "C" like ($1 || '/%')
              order by name collate "C" limit 50`,
        values: [organisation],
        valid: (rows) =>
          rows.length === Math.min(data.objects / data.tenants, 50) &&
          rows.every(
            (row, i) =>
              String(row["name"]).startsWith(`${organisation}/`) &&
              (i === 0 || String(rows[i - 1]?.["name"]) < String(row["name"])),
          ),
      };
    case "customRole":
      return {
        sql: "select id from permdock.permitted_tenant_ids('item.update') as t(id)",
        values: [],
        valid: (rows) => rows.length === 1 && rows[0]?.["id"] === organisation,
      };
    case "memberships": {
      const expected = new Set(
        Array.from({ length: CALLER_TENANTS }, (_, i) =>
          org((tenant + i) % TENANTS),
        ),
      );
      return {
        sql: "select id from permdock.permitted_tenant_ids('item.read') as t(id)",
        values: [],
        valid: (rows) =>
          rows.length === CALLER_TENANTS &&
          new Set(rows.map((row) => row["id"])).size === CALLER_TENANTS &&
          rows.every((row) => expected.has(String(row["id"]))),
      };
    }
    case "subject":
    case "tenantSubject": {
      const scoped = shape === "tenantSubject";
      return {
        sql: `select permdock.permdock_subject(${scoped ? "$1::text" : ""}) as subject`,
        values: scoped ? [organisation] : [],
        valid: (rows) => {
          const subject = rows[0]?.["subject"];
          return (
            typeof subject === "object" &&
            subject !== null &&
            "id" in subject &&
            subject.id === caller(tenant) &&
            "memberships" in subject &&
            Array.isArray(subject.memberships) &&
            subject.memberships.length === (scoped ? 1 : CALLER_TENANTS) &&
            "customRoles" in subject &&
            Array.isArray(subject.customRoles) &&
            subject.customRoles.length === 1 &&
            (!scoped ||
              ("tenant" in subject && subject.tenant === organisation))
          );
        },
      };
    }
    default: {
      const exhaustive: never = shape;
      throw new Error(`Unknown query ${String(exhaustive)}`);
    }
  }
}

export async function authenticated<T>(
  pool: Pool,
  user: string,
  work: (client: PoolClient, waitMs: number) => Promise<T>,
  commit = false,
): Promise<T> {
  const queued = performance.now();
  const client = await pool.connect();
  const waitMs = performance.now() - queued;
  let completed = false;
  try {
    await client.query("begin; set local role authenticated");
    await client.query("select set_config('request.jwt.claims', $1, true)", [
      JSON.stringify({ sub: user, role: "authenticated" }),
    ]);
    const result = await work(client, waitMs);
    await client.query(commit ? "commit" : "rollback");
    completed = true;
    return result;
  } finally {
    // A failed transaction must never return to the pool with its local claims.
    client.release(!completed);
  }
}

export function percentiles(values: number[]) {
  if (values.length === 0) return null;
  const sorted = values.toSorted((a, b) => a - b);
  const at = (p: number) => sorted[Math.ceil(p * sorted.length) - 1];
  return { p50: at(0.5), p95: at(0.95), p99: at(0.99) };
}

type Sample = { shape: Shape; ms: number; poolWaitMs: number; bytes: number };

function summary(samples: Sample[]) {
  return {
    successes: samples.length,
    latencyMs: percentiles(samples.map((s) => s.ms)),
    poolWaitMs: percentiles(samples.map((s) => s.poolWaitMs)),
    responseBytes: samples.reduce((sum, s) => sum + s.bytes, 0),
  };
}

async function measure(
  pool: Pool,
  data: Dataset,
  shape: Shape,
  sequence: number,
  tenant: number,
): Promise<Sample> {
  const { sql, values, valid } = request(data, shape, tenant, sequence);
  const started = performance.now();
  let poolWaitMs = 0;
  const result = await authenticated(
    pool,
    caller(tenant),
    async (client, waitMs) => {
      poolWaitMs = waitMs;
      const response = await client.query<Row>(sql, values);
      if (!valid(response.rows))
        throw new Error(`Unexpected ${shape} result for tenant ${tenant}`);
      return response.rows;
    },
    true,
  );
  const bytes = Buffer.byteLength(JSON.stringify(result));
  return { shape, bytes, ms: performance.now() - started, poolWaitMs };
}

export async function trial(
  pool: Pool,
  data: Dataset,
  concurrency: number,
  mixed: boolean,
  run: number,
) {
  const shapes = mixed ? MIXED : READS;
  const target =
    run === 0
      ? Math.max(concurrency * 2, shapes.length)
      : shapes.length * (data.tier === "smoke" ? 6 : 128);
  const samples: Sample[] = [];
  const errors: string[] = [];
  let next = 0;
  let peakRssBytes = process.memoryUsage.rss();
  const cpu = process.cpuUsage();
  const started = performance.now();
  async function worker(): Promise<void> {
    while (next < target && errors.length === 0) {
      if (performance.now() - started > 60_000) {
        errors.push("Trial exceeded 60 seconds.");
        break;
      }
      const index = next;
      next += 1;
      const offset = index % shapes.length;
      const shape = shapes[offset] ?? "first";
      const sequence = index + Math.max(run - 1, 0) * target;
      // Advance each shape independently: a stride of ten visits only 100 tenants.
      const tenant =
        (Math.floor(sequence / shapes.length) * 37 + offset * 100) %
        data.tenants;
      try {
        samples.push(await measure(pool, data, shape, sequence, tenant));
        if (samples.length % 16 === 0) {
          peakRssBytes = Math.max(peakRssBytes, process.memoryUsage.rss());
        }
      } catch (error) {
        errors.push(`${shape}: ${String(error).slice(0, 300)}`);
      }
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  const elapsedMs = performance.now() - started;
  const { user, system } = process.cpuUsage(cpu);
  return {
    workload: mixed ? "mixed" : "reads",
    concurrency,
    trial: run,
    target,
    ...summary(samples),
    elapsedMs,
    successesPerSecond: (samples.length * 1000) / elapsedMs,
    runnerCpuMs: { user: user / 1000, system: system / 1000 },
    runnerPeakRssBytes: Math.max(peakRssBytes, process.memoryUsage.rss()),
    failures: errors.length,
    errors,
    byShape: Object.fromEntries(
      shapes.map((shape) => [
        shape,
        summary(samples.filter((s) => s.shape === shape)),
      ]),
    ),
  };
}
