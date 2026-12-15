import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { availableParallelism, loadavg } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PERMDOCK = join(ROOT, "packages", "permdock");
const BUDGET = join(ROOT, "scripts", "typecheck-perf.json");
/** Headroom over the recorded count before the gate fails. */
const INSTANTIATION_SLACK = 1.1;
/**
 * One checker is CPU-bound, so a wall-clock ceiling only means something when
 * the machine has a free core. A one-minute load average above the core count
 * (a parallel `verify`, another build) stretches `Check time` without any type
 * getting slower; the ceiling then only reports. The instantiation count, which
 * does not depend on load, is always enforced.
 */
function overloaded(): boolean {
  return (loadavg()[0] ?? 0) > availableParallelism();
}

/**
 * The recorded ceilings come from one platform (`platform` in the budget file,
 * `process.platform` and `process.arch` joined, as in
 * `scripts/runtime-perf.json`). Another platform checks types at another speed,
 * so there the ceilings print as notes. CI runners share their cores with the
 * rest of the turbo run, so check time there only reports either way.
 */
const PLATFORM = `${process.platform}-${process.arch}`;

const PROJECTS = {
  src: "tsconfig.json",
  tests: "tests/tsconfig.json",
} as const;

type Project = keyof typeof PROJECTS;

interface Budget {
  /**
   * Recorded with `--checkers 1`, the only setting that counts
   * deterministically.
   */
  readonly instantiations: number;
  /** Wall-clock ceiling in seconds, loose because it depends on the machine. */
  readonly maxCheckSeconds: number;
}

interface Measured {
  readonly instantiations: number;
  readonly checkSeconds: number;
}

function diagnostic(output: string, label: string): number {
  const match = new RegExp(`^${label}:\\s+([\\d.]+)`, "mu").exec(output);
  if (match?.[1] === undefined) {
    throw new Error(`tsc --extendedDiagnostics printed no "${label}" line`);
  }
  return Number(match[1]);
}

function measure(project: Project): Measured {
  const result = spawnSync(
    "pnpm",
    [
      "exec",
      "tsc",
      "--noEmit",
      "--checkers",
      "1",
      "--extendedDiagnostics",
      "-p",
      PROJECTS[project],
    ],
    { cwd: PERMDOCK, encoding: "utf8" },
  );
  if (result.status !== 0) {
    throw new Error(
      `tsc failed for ${project}:\n${result.stdout}${result.stderr}`,
    );
  }
  return {
    instantiations: diagnostic(result.stdout, "Instantiations"),
    checkSeconds: diagnostic(result.stdout, "Check time"),
  };
}

type Budgets = Record<Project, Budget> & { readonly platform: string };

function readBudget(): Budgets {
  // SAFETY: the budget file is written by this script in this shape
  return JSON.parse(readFileSync(BUDGET, "utf8")) as Budgets;
}

const write = process.argv.includes("--write");
const budget = readBudget();
const failures: string[] = [];
const next: Record<string, Budget | string> = { platform: budget.platform };
const enforceCheckTime =
  PLATFORM === budget.platform &&
  process.env["CI"] === undefined &&
  !overloaded();
if (PLATFORM !== budget.platform) {
  process.stdout.write(
    `check time: recorded on ${budget.platform}, measured on ${PLATFORM}; the ceilings only report\n`,
  );
}

for (const project of ["src", "tests"] as const) {
  const measured = measure(project);
  const limit = budget[project];
  next[project] = {
    instantiations: measured.instantiations,
    maxCheckSeconds: limit.maxCheckSeconds,
  };
  process.stdout.write(
    `${project}: ${measured.instantiations} instantiations (recorded ${limit.instantiations}), check ${measured.checkSeconds}s (ceiling ${limit.maxCheckSeconds}s)\n`,
  );
  if (measured.instantiations > limit.instantiations * INSTANTIATION_SLACK) {
    failures.push(
      `${project}: ${measured.instantiations} instantiations is more than ${INSTANTIATION_SLACK}x the recorded ${limit.instantiations}`,
    );
  }
  if (enforceCheckTime && measured.checkSeconds > limit.maxCheckSeconds) {
    failures.push(
      `${project}: check time ${measured.checkSeconds}s is over the ${limit.maxCheckSeconds}s ceiling`,
    );
  }
}

if (write) {
  writeFileSync(BUDGET, `${JSON.stringify(next, null, 2)}\n`);
  process.stdout.write(`Recorded ${BUDGET}\n`);
} else if (failures.length > 0) {
  process.stderr.write(
    `${failures.join("\n")}\nFind the type that grew, or record the new count on purpose with \`pnpm typecheck:perf --write\`.\n`,
  );
  process.exitCode = 1;
}
