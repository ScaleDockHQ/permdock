import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { SCALE, writeScaleProject } from "./scale-fixture.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(ROOT, "packages", "permdock", "dist", "cli", "bin.js");
const BUDGET = join(ROOT, "scripts", "generate-perf.json");
const FIXTURES = join(ROOT, "tests", "integration", "fixtures");
/**
 * Headroom over the recorded peak RSS before the gate fails. Wall time is
 * printed against the idle recording and not enforced: a `pnpm verify` run
 * shares the machine with the rest of turbo, so the clock is not the cost.
 */
const SLACK = 1.1;
/**
 * Headroom over the recorded CPU time (user plus system) of the scale runs. CPU
 * time does not count waiting, so it holds on a shared runner where wall time
 * does not; it still varies more than memory between runs.
 */
const CPU_SLACK = 1.5;

/**
 * Both fixtures: the small one runs the rls plugin only, the large one every
 * plugin.
 */
const FIXTURE_RUNS = [
  { name: "small", dir: "generate-perf", only: ["--only", "rls"] },
  { name: "large", dir: "generate-perf-large", only: [] },
] as const;

interface Sample {
  /** Wall-clock milliseconds. */
  readonly ms: number;
  /** Peak resident set, kilobytes, from `/usr/bin/time`. */
  readonly rssKb: number;
  /** User plus system CPU milliseconds, from `/usr/bin/time`. */
  readonly cpuMs?: number;
}

/**
 * The synthetic project of `scripts/scale-fixture.ts` (537 tables, 53 MB of
 * SQL, 2,000 sources) over the large fixture's policy. A cold run reads every
 * file; a warm run repeats it with the facts the cold run cached.
 */
interface ScaleBudget {
  /**
   * `process.platform` of the machine the numbers come from. The same work
   * peaks about 1.13x higher on macOS than on the Linux runner (708 MB against
   * 636 MB for `doctor --no-cache` on one commit), which is over the slack, so
   * on another platform the scale runs only report.
   */
  readonly platform: string;
  /** `generate --only rls --dry-run --no-cache`. */
  readonly generateCold: Sample;
  /** The same without `--no-cache`, after one run that fills the cache. */
  readonly generateWarm: Sample;
  /** `doctor --no-cache`. */
  readonly doctorCold: Sample;
  /** `doctor`, after one run that fills the cache. */
  readonly doctorWarm: Sample;
}

interface FixtureBudget {
  /** `--no-cache`: every plugin emits. */
  readonly cold: Sample;
  /** A second run over an unchanged policy: the cache answers. */
  readonly warm: Sample;
  /** A one-line edit of `policy.ts`, then a full generate. */
  readonly oneFile: Sample;
}

interface Budget {
  readonly small: FixtureBudget;
  readonly large: FixtureBudget;
  readonly scale: ScaleBudget;
  /**
   * Reference only, never gated: `permdock rls generate` cold on origin/main
   * (d29d6d62b) over the large fixture, and `generate --only rls --no-cache` on
   * this branch over the same fixture, median of six idle runs.
   */
  readonly main: {
    readonly rlsGenerateCold: Sample;
    readonly branchRlsOnlyCold: Sample;
  };
}

function readBudget(): Budget {
  // SAFETY: this script writes the file in this shape.
  return JSON.parse(readFileSync(BUDGET, "utf8")) as Budget;
}

/** macOS `time -l` reports bytes; GNU `time -v` reports kilobytes. */
function peakRssKb(report: string): number {
  const darwin = /^\s*(\d+)\s+maximum resident set size/mu.exec(report);
  if (darwin?.[1] !== undefined) {
    return Math.round(Number(darwin[1]) / 1024);
  }
  const gnu = /Maximum resident set size \(kbytes\):\s*(\d+)/u.exec(report);
  if (gnu?.[1] !== undefined) {
    return Number(gnu[1]);
  }
  throw new Error("time printed no peak resident set size");
}

/** User plus system CPU from macOS `time -l` or GNU `time -v`, in ms. */
function cpuMs(report: string): number {
  const darwin = /^\s*[\d.]+\s+real\s+([\d.]+)\s+user\s+([\d.]+)\s+sys/mu.exec(
    report,
  );
  if (darwin?.[1] !== undefined && darwin[2] !== undefined) {
    return Math.round((Number(darwin[1]) + Number(darwin[2])) * 1000);
  }
  const user = /User time \(seconds\):\s*([\d.]+)/u.exec(report)?.[1];
  const system = /System time \(seconds\):\s*([\d.]+)/u.exec(report)?.[1];
  if (user !== undefined && system !== undefined) {
    return Math.round((Number(user) + Number(system)) * 1000);
  }
  throw new Error("time printed no CPU time");
}

function timeCommand(): {
  readonly bin: string;
  readonly prefix: readonly string[];
  readonly hint: string;
} {
  if (process.platform === "darwin") {
    return {
      bin: "/usr/bin/time",
      prefix: ["-l"],
      hint: "it ships with macOS",
    };
  }
  if (process.platform === "linux") {
    return {
      bin: "/usr/bin/time",
      prefix: ["-v"],
      hint: "install GNU time, for example `apt-get install time` on Debian or Ubuntu",
    };
  }
  throw new Error(
    `generate:perf has no peak-RSS probe for ${process.platform}`,
  );
}

function measure(
  cwd: string,
  args: readonly string[],
  /** Exit codes that still count as a run; a doctor report may exit 1. */
  accept: readonly number[] = [0],
): Sample {
  const time = timeCommand();
  const start = performance.now();
  const result = spawnSync(
    time.bin,
    [...time.prefix, process.execPath, BIN, ...args],
    { cwd, encoding: "utf8", env: { ...process.env, PERMDOCK_AGENT: "no" } },
  );
  const ms = Math.round(performance.now() - start);
  if (result.error !== undefined) {
    throw new Error(
      `generate:perf needs ${time.bin} for peak RSS (${result.error.message}); ${time.hint}`,
    );
  }
  const code = result.status ?? 1;
  if (!accept.includes(code)) {
    throw new Error(
      `permdock ${args.join(" ")} exited ${code}\n${result.stderr}`,
    );
  }
  return { ms, rssKb: peakRssKb(result.stderr), cpuMs: cpuMs(result.stderr) };
}

function prepare(dir: string): string {
  // Under the integration workspace so `permdock` resolves from its node_modules.
  const root = join(ROOT, "tests", "integration", "tmp");
  mkdirSync(root, { recursive: true });
  const cwd = mkdtempSync(join(root, "generate-perf-"));
  cpSync(join(FIXTURES, dir), cwd, { recursive: true });
  return cwd;
}

function measureFixture(run: (typeof FIXTURE_RUNS)[number]): FixtureBudget {
  const cwd = prepare(run.dir);
  try {
    const base = ["generate", ...run.only] as const;
    const cold = measure(cwd, [...base, "--no-cache"]);
    // The first cached run writes the cache entry; the second reads it.
    measure(cwd, base);
    const warm = measure(cwd, base);
    const policyPath = join(cwd, "policy.ts");
    writeFileSync(
      policyPath,
      `${readFileSync(policyPath, "utf8")}\n// one-file change\n`,
    );
    const oneFile = measure(cwd, base);
    return { cold, warm, oneFile };
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

function measureScale(): ScaleBudget {
  const cwd = prepare("generate-perf-large");
  try {
    const bytes = writeScaleProject(cwd);
    process.stdout.write(
      `scale: ${String(SCALE.tables)} tables, ${String(SCALE.migrations)} migrations, ${String(Math.round(bytes / 1e6))} MB of SQL, ${String(SCALE.sources)} sources\n`,
    );
    const generate = ["generate", "--only", "rls", "--dry-run"] as const;
    const generateCold = measure(cwd, [...generate, "--no-cache"]);
    measure(cwd, generate);
    const generateWarm = measure(cwd, generate);
    const doctorCold = measure(cwd, ["doctor", "--no-cache"], [0, 1]);
    measure(cwd, ["doctor"], [0, 1]);
    const doctorWarm = measure(cwd, ["doctor"], [0, 1]);
    return {
      platform: process.platform,
      generateCold,
      generateWarm,
      doctorCold,
      doctorWarm,
    };
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

/** The scale runs that grew past the RSS or CPU slack. */
function scaleFailures(
  measured: ScaleBudget,
  budget: ScaleBudget,
): readonly string[] {
  const failures: string[] = [];
  const enforced = measured.platform === budget.platform;
  if (!enforced) {
    process.stdout.write(
      `scale: recorded on ${budget.platform}, measured on ${measured.platform}; these runs only report\n`,
    );
  }
  for (const key of [
    "generateCold",
    "generateWarm",
    "doctorCold",
    "doctorWarm",
  ] as const) {
    const got = measured[key];
    const limit = budget[key];
    process.stdout.write(
      `scale ${key}: ${got.ms} ms (recorded ${limit.ms}), CPU ${String(got.cpuMs)} ms (recorded ${String(limit.cpuMs)}), peak RSS ${got.rssKb} KB (recorded ${limit.rssKb})\n`,
    );
    if (!enforced) {
      continue;
    }
    if (got.rssKb > limit.rssKb * SLACK) {
      failures.push(
        `scale ${key}: peak RSS ${got.rssKb} KB is more than ${SLACK}x the recorded ${limit.rssKb} KB`,
      );
    }
    if (
      got.cpuMs !== undefined &&
      limit.cpuMs !== undefined &&
      got.cpuMs > limit.cpuMs * CPU_SLACK
    ) {
      failures.push(
        `scale ${key}: CPU ${String(got.cpuMs)} ms is more than ${CPU_SLACK}x the recorded ${String(limit.cpuMs)} ms`,
      );
    }
  }
  return failures;
}

function main(): void {
  const write = process.argv.includes("--write");
  const recorded = readBudget();
  const scale = measureScale();
  // `--write` on another platform keeps the recorded scale budget: replacing
  // it would turn the gate off where it runs.
  const keepScale = write && scale.platform !== recorded.scale.platform;
  const measured: Budget = {
    small: measureFixture(FIXTURE_RUNS[0]),
    large: measureFixture(FIXTURE_RUNS[1]),
    scale: keepScale ? recorded.scale : scale,
    main: recorded.main,
  };
  const budget = write ? measured : recorded;
  const failures: string[] = [];
  for (const run of FIXTURE_RUNS) {
    for (const key of ["cold", "warm", "oneFile"] as const) {
      const got = measured[run.name][key];
      const limit = budget[run.name][key];
      process.stdout.write(
        `${run.name} ${key}: ${got.ms} ms (recorded ${limit.ms}), peak RSS ${got.rssKb} KB (recorded ${limit.rssKb})\n`,
      );
      if (got.rssKb > limit.rssKb * SLACK) {
        failures.push(
          `${run.name} ${key}: peak RSS ${got.rssKb} KB is more than ${SLACK}x the recorded ${limit.rssKb} KB`,
        );
      }
    }
  }
  failures.push(...scaleFailures(scale, budget.scale));
  if (write) {
    writeFileSync(BUDGET, `${JSON.stringify(measured, null, 2)}\n`);
    process.stdout.write(`Recorded ${BUDGET}\n`);
  } else if (failures.length > 0) {
    process.stderr.write(
      `${failures.join("\n")}\nFind what grew, or record the new numbers on purpose with \`pnpm generate:perf --write\`.\n`,
    );
    process.exitCode = 1;
  }
}

main();
