import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import type { PermDock } from "../../src/core/permdock.ts";

import { createAgentKernel } from "../../src/agent/kernel.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { mayUseOf } from "../../src/core/may-use.ts";
import { defineOperations } from "../../src/core/operations.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { snapshotFor } from "../../src/core/snapshot-for.ts";
import { anonymousSubject } from "../../src/core/subject.ts";
import { joseTokenSigner } from "../../src/jwt/signer.ts";
import { joseTokenVerifier } from "../../src/jwt/verifier.ts";
import {
  signRunTicket,
  subjectFromRunTicket,
} from "../../src/server/run-ticket.ts";
import { createPermDock as createWorkflowPermDock } from "../../src/workflow/index.ts";
import { compareCell } from "./runtime-gate.ts";
import {
  CUSTOM_ROLE_TIERS,
  DECIDE_IDS,
  FILTER_ROWS,
  MEMBERSHIP_TIERS,
  ROLE_TIERS,
  TENANT_LOOP,
  TOOL_COUNT,
  customRolesFor,
  permissions,
  policy,
  rowsFor,
  sourceFor,
  tenantId,
  toolPermissions,
  userFor,
} from "./scale-matrix.ts";

const ROOT = path.join(import.meta.dirname, "../../../..");
const OUT = path.join(ROOT, "scripts", "runtime-perf.json");
/** Wall-clock budget per measurement, after one warm-up call. */
const BUDGET_MS = 150;
const MIN_RUNS = 3;

type Timing = { readonly medianMs: number; readonly runs: number };

const SLOW_MS = 10_000;
const SKIP_ABOVE = 20_000;

function measure(work: () => unknown, minRuns = MIN_RUNS): Timing {
  const first = performance.now();
  work();
  if (performance.now() - first > SLOW_MS) {
    return { medianMs: Math.round(performance.now() - first), runs: 1 };
  }
  const samples: number[] = [];
  const started = performance.now();
  while (
    samples.length < minRuns ||
    (performance.now() - started < BUDGET_MS && samples.length < 200)
  ) {
    const at = performance.now();
    work();
    samples.push(performance.now() - at);
  }
  samples.sort((a, b) => a - b);
  const median = samples[Math.floor(samples.length / 2)] ?? 0;
  return { medianMs: Math.round(median * 1000) / 1000, runs: samples.length };
}

async function measureAsync(
  work: () => Promise<unknown>,
  minRuns = MIN_RUNS,
): Promise<Timing> {
  const first = performance.now();
  await work();
  if (performance.now() - first > SLOW_MS) {
    return { medianMs: Math.round(performance.now() - first), runs: 1 };
  }
  const samples: number[] = [];
  const started = performance.now();
  while (
    samples.length < minRuns ||
    (performance.now() - started < BUDGET_MS && samples.length < 200)
  ) {
    const at = performance.now();
    await work();
    samples.push(performance.now() - at);
  }
  samples.sort((a, b) => a - b);
  const median = samples[Math.floor(samples.length / 2)] ?? 0;
  return { medianMs: Math.round(median * 1000) / 1000, runs: samples.length };
}

/** Wall-clock cap for one slow operation; the record states how much it covered. */
const CAP_MS = 5000;

function capped<T>(
  items: readonly T[],
  chunk: number,
  work: (part: readonly T[]) => unknown,
): { readonly measured: number; readonly totalMs: number } {
  const started = performance.now();
  let measured = 0;
  while (measured < items.length && performance.now() - started < CAP_MS) {
    work(items.slice(measured, measured + chunk));
    measured += Math.min(chunk, items.length - measured);
  }
  return {
    measured,
    totalMs: Math.round((performance.now() - started) * 1000) / 1000,
  };
}

async function cappedAsync<T>(
  items: readonly T[],
  chunk: number,
  work: (part: readonly T[]) => Promise<unknown>,
): Promise<{ readonly measured: number; readonly totalMs: number }> {
  const started = performance.now();
  let measured = 0;
  while (measured < items.length && performance.now() - started < CAP_MS) {
    await work(items.slice(measured, measured + chunk));
    measured += Math.min(chunk, items.length - measured);
  }
  return {
    measured,
    totalMs: Math.round((performance.now() - started) * 1000) / 1000,
  };
}

/** Measurements of one cell `--check` takes before it fails the cell. */
const ATTEMPTS = 3;
const CHECK = process.argv.includes("--check");
const FIXED = process.argv.includes("--fixed");
const ONLY = process.argv.includes("--quick") || CHECK;
const memberships = ONLY ? [1, 150] : MEMBERSHIP_TIERS;
const roleTiers = ONLY ? [1, 20] : ROLE_TIERS;
const customTiers = ONLY ? [0, 500] : CUSTOM_ROLE_TIERS;

const filterRows = rowsFor(FILTER_ROWS, tenantId(0));
const ids = Array.from(
  { length: DECIDE_IDS },
  (_, index) => `i${String(index)}`,
);
const loaded = new Map(
  rowsFor(DECIDE_IDS, tenantId(0)).map((row) => [row.id, row]),
);
const tools = toolPermissions();
/** Twice the largest membership tier: half the ids name no held tenant. */
const workspaceIds = Array.from({ length: 1000 }, (_, index) =>
  tenantId(index),
);
const BENCH_JWK = {
  crv: "Ed25519",
  d: "qco_Uh5slpzay2a-eC3woOxpC4DlS6aEzLtBRjrdtd4",
  x: "79ab4WR6Eb9LkefWpmh5ZlvjXg7wqVGNMwIEHQqduIQ",
  kty: "OKP",
  kid: "2026-09",
  alg: "Ed25519",
};
const { d: _benchD, ...BENCH_PUBLIC_JWK } = BENCH_JWK;
const BENCH_ISSUER = "https://app.example.com";
const BENCH_AUDIENCE = "https://runs.example.com";

const benchSigner = joseTokenSigner({
  key: BENCH_JWK,
  alg: "Ed25519",
  kid: "2026-09",
  issuer: BENCH_ISSUER,
  audience: BENCH_AUDIENCE,
});
const benchVerifier = joseTokenVerifier({
  jwks: { keys: [BENCH_PUBLIC_JWK] },
  algorithms: ["Ed25519"],
});

const benchRow = { id: "i0", orgId: tenantId(0), ownerId: "u-scale" };
const benchOperations = defineOperations(permissions, {
  read_item: { permission: permissions.item.read, data: () => benchRow },
  update_item: { permission: permissions.item.update, data: () => benchRow },
  ...Object.fromEntries(
    tools
      .slice(0, 20)
      .map((permission, index) => [
        `invoke_tool_${String(index)}`,
        { permission },
      ]),
  ),
});
const benchAgentKernel = createAgentKernel<object>(policy, {
  adapter: "bench",
  subject: () => anonymousSubject(),
  tools: benchOperations,
});

/** Tenants a `tenant()` loop walks, as a page of rows from several tenants does. */
const LOOP_TENANTS = 12;

const cells: Record<string, unknown> = {};
let flush: () => void = () => undefined;
const record = {
  node: process.version,
  platform: `${process.platform}-${process.arch}`,
  recordedAt: new Date().toISOString(),
  quick: ONLY,
  toolCount: TOOL_COUNT,
  filterRows: FILTER_ROWS,
  decideIds: DECIDE_IDS,
  tenantLoop: TENANT_LOOP,
  capMs: CAP_MS,
  note: "filter100k, mayUse300, decideIds1000 and tenantLoop1000 stop at capMs and state how many rows, tools, ids or calls they covered. tenantLoop1000 is tenant(id).can() over the first 12 held tenants in turn. snapshotCan is can() on fromSnapshot of the instance snapshot. filterIds is one call over 1,000 workspace ids. A measurement whose first call took over 10 s runs once (runs: 1). medianMs per call; keys are memberships (m), roles per membership (r) and custom roles per tenant (c). Cells missing from the file were not reached.",
  cells,
};
flush = (): void => {
  if (process.argv.includes("--write") && !CHECK) {
    writeFileSync(OUT, `${JSON.stringify(record, null, 2)}\n`);
  }
};

async function measureCell(
  memberCount: number,
  roleCount: number,
  customCount: number,
): Promise<Record<string, unknown>> {
  const user = userFor(memberCount, roleCount, customCount);
  const tenant = tenantId(0);
  const source = sourceFor(memberCount, customCount);
  const build = () =>
    getPermDockSync(policy, user, { tenant, customRoles: source });
  const instance = build();
  const own = { id: "i0", orgId: tenant, ownerId: "u-scale" };
  const row: Record<string, unknown> = {};
  row["instanceBuild"] = measure(build);
  row["can"] = measure(() => instance.can(permissions.item.update, own));
  row["filter100k"] = capped(filterRows, 5000, (part) =>
    instance.filter(permissions.item.update, part),
  );
  row["where"] = measure(() => instance.where(permissions.item.update));
  row["mayUse300"] = capped(tools, 1, ([permission]) =>
    permission === undefined ? false : instance.mayUse(permission),
  );
  row["decideIds1000"] = await cappedAsync(ids, 25, (part) =>
    instance.decideIds(permissions.item.read, part, { data: () => loaded }),
  );
  const loop = Array.from({ length: TENANT_LOOP }, (_, index) => {
    const orgId = tenantId(index % Math.min(memberCount, LOOP_TENANTS));
    return { id: `i${String(index)}`, orgId, ownerId: "u-scale" };
  });
  row["tenantLoop1000"] = capped(loop, 1, ([item]) =>
    item === undefined
      ? false
      : instance.tenant(item.orgId).can(permissions.item.read, item),
  );
  const local = fromSnapshot(instance.snapshot());
  row["snapshotCan"] = measure(() => local.can(permissions.item.update, own));
  row["filterIds"] = measure(
    () => instance.filterIds(permissions.workspace.read, workspaceIds),
    1,
  );
  const customRoles = customRolesFor(memberCount, customCount);
  const snapshot = snapshotFor(policy, user, { tenant, customRoles });
  row["snapshotFor"] = measure(
    () => snapshotFor(policy, user, { tenant, customRoles }),
    1,
  );
  row["snapshotBytes"] = JSON.stringify(snapshot).length;

  const principalRecord = {
    id: user.id,
    tenant,
    memberships: user.memberships,
  };
  const principals = {
    principal: (id: string) => (id === user.id ? principalRecord : null),
  };
  const ticketInput = {
    kind: "caller" as const,
    principal: user.id,
    tenant,
    actor: { id: "agent_bench", kind: "agent" },
    delegation: {
      scopes: [permissions.item.read.scope, permissions.item.update.scope],
    },
    binding: { tools: ["read_item", "update_item"] },
    expiresIn: 3600,
  };
  row["signRunTicket"] = await measureAsync(() =>
    signRunTicket(ticketInput, benchSigner),
  );
  const ticket = await signRunTicket(ticketInput, benchSigner);
  row["verifyRunTicket"] = await measureAsync(() =>
    subjectFromRunTicket(ticket, {
      verifier: benchVerifier,
      principals,
      issuer: BENCH_ISSUER,
      audience: BENCH_AUDIENCE,
    }),
  );
  const workflow = createWorkflowPermDock(policy, {
    signer: benchSigner,
    verifier: benchVerifier,
    principals,
    customRoles: source,
    issuer: BENCH_ISSUER,
    audience: BENCH_AUDIENCE,
  });
  row["decideStep"] = await measureAsync(() =>
    workflow.decideStep(
      ticket,
      benchOperations.read_item,
      { id: "i0" },
      { stepId: "step_bench" },
    ),
  );
  row["forInstance"] = measure(() => benchAgentKernel.forInstance(instance));
  const boundKernel = benchAgentKernel.forInstance(instance);
  row["operationCatalog"] = await measureAsync(() =>
    boundKernel.operationCatalog({}),
  );
  return row;
}

type Baseline = {
  readonly node?: string;
  readonly platform?: string;
  readonly cells?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
};

function readBaseline(): Baseline {
  const parsed: unknown = JSON.parse(readFileSync(OUT, "utf8"));
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("PermDock: scripts/runtime-perf.json is not an object");
  }
  // SAFETY: this script writes the file in this shape.
  return parsed as Baseline;
}

/**
 * `--check`: runs the quick matrix cells the committed baseline measured and
 * fails above its margin. A cell the baseline skipped, or lacks, stays
 * skipped.
 */
/** One pass over every tool permission through `mayUseOf`, in milliseconds. */
function mayUseTime(permdock: PermDock): number {
  const mayUse = mayUseOf(permdock);
  const asked = toolPermissions();
  const started = performance.now();
  const used = asked.filter((permission) => mayUse(permission));
  if (used.length !== asked.length) {
    throw new Error(
      `PermDock: mayUse granted ${String(used.length)} of ${String(asked.length)} tools`,
    );
  }
  return performance.now() - started;
}

/**
 * The expanded view must beat the wire snapshot on a subject with 150
 * memberships of 20 roles. Best of `ATTEMPTS` passes, so one noisy pass does
 * not fail the gate.
 */
function checkMayUseView(): string | undefined {
  const base = getPermDockSync(policy, userFor(150, 20, 0), {
    tenant: tenantId(0),
  });
  let direct = Infinity;
  let wire = Infinity;
  for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
    // A spread copy drops the expanded view, so its first mayUse reads `snapshot()`.
    wire = Math.min(wire, mayUseTime({ ...base }));
    direct = Math.min(direct, mayUseTime(base));
  }
  process.stdout.write(
    `mayUse view: direct ${direct.toFixed(1)} ms, wire ${wire.toFixed(1)} ms\n`,
  );
  return direct < wire
    ? undefined
    : `mayUse on the expanded view (${direct.toFixed(1)} ms) is not faster than through the wire snapshot (${wire.toFixed(1)} ms)`;
}

async function check(): Promise<void> {
  const baseline = readBaseline();
  const sameMachine =
    baseline.platform === `${process.platform}-${process.arch}` &&
    baseline.node?.split(".")[0] === process.version.split(".")[0];
  const failures: string[] = [];
  for (const memberCount of memberships) {
    for (const roleCount of roleTiers) {
      for (const customCount of customTiers) {
        const key = `m${String(memberCount)}-r${String(roleCount)}-c${String(customCount)}`;
        const recorded = baseline.cells?.[key];
        if (recorded === undefined || "skipped" in recorded) {
          process.stdout.write(
            `${key} skipped: not measured in the baseline\n`,
          );
          continue;
        }
        // A noisy neighbour slows one run; a regression slows every run.
        let verdict = compareCell(
          key,
          recorded,
          await measureCell(memberCount, roleCount, customCount),
          sameMachine,
        );
        for (
          let attempt = 1;
          attempt < ATTEMPTS && verdict.failures.length > 0;
          attempt += 1
        ) {
          verdict = compareCell(
            key,
            recorded,
            await measureCell(memberCount, roleCount, customCount),
            sameMachine,
          );
        }
        failures.push(...verdict.failures);
        for (const note of verdict.notes) {
          process.stdout.write(`note: ${note}\n`);
        }
        process.stdout.write(
          `${key} ${verdict.failures.length === 0 ? "ok" : "over"}\n`,
        );
      }
    }
  }
  const viewFailure = checkMayUseView();
  if (viewFailure !== undefined) {
    failures.push(viewFailure);
  }
  if (!sameMachine) {
    process.stdout.write(
      `timings are notes: the baseline was recorded on ${baseline.platform ?? "?"} ${baseline.node ?? "?"}, this is ${process.platform}-${process.arch} ${process.version}\n`,
    );
  }
  if (failures.length > 0) {
    process.stderr.write(`${failures.join("\n")}\n`);
    process.exitCode = 1;
  }
}

/** Fixed work for comparing revisions: no wall-clock cap and no baseline writes. */
function runFixed(): void {
  const tenant = tenantId(0);
  const update = permissions.item.update;
  const expected = filterRows.filter(
    (row) => row.orgId === tenant && row.ownerId === "u-scale",
  );
  for (const [members, roles, custom] of [
    [1, 1, 0],
    [12, 5, 50],
    [150, 20, 0],
  ] as const) {
    const user = userFor(members, roles, custom);
    const options = { tenant, customRoles: sourceFor(members, custom) };
    const build = () => getPermDockSync(policy, user, options);
    const instance = build();
    for (let warm = 0; warm < 10; warm += 1) {
      build();
    }
    instance.filter(update, filterRows.slice(0, 1000));
    const builds = Array.from({ length: 200 }, () => {
      const start = performance.now();
      build();
      return performance.now() - start;
    });
    const passes = Array.from({ length: 3 }, () => {
      const kept: (typeof filterRows)[number][] = [];
      const start = performance.now();
      for (let at = 0; at < filterRows.length; at += 5000) {
        kept.push(...instance.filter(update, filterRows.slice(at, at + 5000)));
      }
      const elapsed = performance.now() - start;
      if (
        kept.length !== expected.length ||
        kept.some((row, index) => row !== expected[index])
      ) {
        throw new Error("PermDock: filter returned unexpected rows");
      }
      return elapsed;
    });
    process.stdout.write(
      `${JSON.stringify({
        members,
        roles,
        custom,
        buildMedianMs: builds.toSorted((a, b) => a - b)[100],
        rows: filterRows.length,
        kept: expected.length,
        filterMs: passes,
      })}\n`,
    );
  }
}

async function run(): Promise<void> {
  if (FIXED) {
    runFixed();
    return;
  }
  if (CHECK) {
    await check();
    return;
  }
  for (const memberCount of memberships) {
    for (const roleCount of roleTiers) {
      for (const customCount of customTiers) {
        const key = `m${String(memberCount)}-r${String(roleCount)}-c${String(customCount)}`;
        if (memberCount * customCount > SKIP_ABOVE) {
          cells[key] = {
            skipped: `memberships × custom roles over ${String(SKIP_ABOVE)}: one probe of this size ran longer than 100 minutes without finishing`,
          };
          flush();
          continue;
        }
        const row = await measureCell(memberCount, roleCount, customCount);
        cells[key] = row;
        process.stdout.write(
          `${key} ${JSON.stringify(row["instanceBuild"])}\n`,
        );
        flush();
      }
    }
  }
}

// Top-level await is banned for this package; a promise chain keeps the module loadable with require(esm).
// oxlint-disable-next-line unicorn/prefer-top-level-await
run()
  .then(() => {
    if (!FIXED) {
      flush();
      process.stdout.write(CHECK ? "checked\n" : `done ${OUT}\n`);
    }
  })
  .catch((error: unknown) => {
    throw error;
  });
