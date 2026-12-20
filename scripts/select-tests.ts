/* oxlint-disable turbo/no-undeclared-env-vars -- a CLI, not a Turbo task: SELECT_BASE is not a cache input */
// Runs the test files a diff can reach. Usage: node scripts/select-tests.ts <unit|integration> [--list]
// `unit` is packages/permdock, `integration` is tests/integration. A diff that touches an input the
// module graph cannot see (lockfile, config, workflows, fixtures) runs the whole suite.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, globSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export type Suite = "unit" | "integration";

export interface SuiteConfig {
  readonly cwd: string;
  readonly project: string | null;
  readonly always: readonly string[];
}

export interface SuiteSelection {
  readonly suite: Suite;
  readonly full: boolean;
  readonly widenReason: string | null;
  readonly files: readonly string[];
  readonly needsAuthzenVectors: boolean;
}

const root = path.resolve(import.meta.dirname, "..");

export const AUTHZEN_FIXTURES_DIR =
  "packages/permdock/tests/testing/fixtures/authzen";

export const SUITES: Readonly<Record<Suite, SuiteConfig>> = {
  unit: {
    cwd: "packages/permdock",
    project: null,
    always: [
      "tests/invariants/**/*.test.ts",
      "tests/package/**/*.test.ts",
      "tests/standards/**/*.test.ts",
    ],
  },
  integration: { cwd: "tests/integration", project: "integration", always: [] },
};

// A change here can break a test without appearing in any test's import graph.
export const WIDEN: readonly RegExp[] = [
  /^pnpm-lock\.yaml$/u,
  /^pnpm-workspace\.yaml$/u,
  /(^|\/)package\.json$/u,
  /^turbo\.json$/u,
  /(^|\/)tsconfig[^/]*\.json$/u,
  /(^|\/)vitest[^/]*\.config\.[cm]?[jt]s$/u,
  /^\.github\//u,
  /^scripts\/select-tests\.ts$/u,
  /^(packages\/permdock\/tests|tests\/[^/]+)\/(?!.*\.tsx?$).+/u,
  /^packages\/permdock\/(schemas|rulesets|skills)\//u,
];

function git(cwd: string, ...args: readonly string[]): string {
  return execFileSync("git", [...args], { cwd, encoding: "utf8" }).trim();
}

function parseSuite(value: string | undefined): Suite {
  if (value === "unit" || value === "integration") {
    return value;
  }
  throw new Error("usage: select-tests.ts <unit|integration> [--list]");
}

function say(line: string): void {
  process.stdout.write(`${line}\n`);
}

export function widensSuite(file: string): boolean {
  return WIDEN.some((rx: Readonly<RegExp>) => rx.test(file));
}

/** Whether the selected unit suite needs the downloaded AuthZEN vector fixtures. */
export function needsAuthzenVectors(
  suite: Suite,
  full: boolean,
  files: readonly string[],
  changed: readonly string[],
): boolean {
  if (suite !== "unit") {
    return false;
  }
  if (full) {
    return true;
  }
  return (
    files.some((file) => /tests\/testing\/authzen/u.test(file)) ||
    changed.some(
      (file) =>
        file === "scripts/fetch-authzen-vectors.ts" ||
        file.startsWith("packages/permdock/src/pdp/") ||
        file.startsWith("packages/permdock/tests/testing/authzen"),
    )
  );
}

// `permdock` resolves to src/ for the list step so the graph reaches the library.
export function listChanged(
  config: SuiteConfig,
  mergeBase: string,
  repoRoot: string = root,
): Set<string> {
  const listed = execFileSync(
    "pnpm",
    [
      "exec",
      "vitest",
      "list",
      "--changed",
      mergeBase,
      "--filesOnly",
      ...(config.project === null ? [] : ["--project", config.project]),
    ],
    {
      cwd: path.join(repoRoot, config.cwd),
      encoding: "utf8",
      env: { ...process.env, PERMDOCK_SELECT_SRC: "1" },
    },
  );
  const selected = new Set<string>();
  for (const line of listed.split("\n")) {
    const match = /^(?:\[[^\]]+\]\s+)?(\S+\.test\.tsx?)$/u.exec(line.trim());
    if (match?.[1] !== undefined) {
      selected.add(match[1]);
    }
  }
  return selected;
}

function selectFilesForPaths(
  config: SuiteConfig,
  changedFiles: readonly string[],
  repoRoot: string,
): Set<string> {
  const selected = new Set<string>();
  const prefix = `${config.cwd}/`;
  for (const file of changedFiles) {
    if (file.startsWith(prefix) && /\.test\.tsx?$/u.test(file)) {
      selected.add(file.slice(prefix.length));
      continue;
    }
    if (
      config.cwd === "packages/permdock" &&
      file.startsWith("packages/permdock/src/")
    ) {
      const area =
        file.slice("packages/permdock/src/".length).split("/")[0] ?? "";
      if (area !== "") {
        for (const match of globSync(`tests/${area}/**/*.test.ts`, {
          cwd: path.join(repoRoot, config.cwd),
        })) {
          selected.add(match);
        }
      }
    }
  }
  return selected;
}

function alwaysPatternFiles(
  config: SuiteConfig,
  repoRoot: string,
): readonly string[] {
  return config.always.flatMap((pattern) =>
    globSync(pattern, { cwd: path.join(repoRoot, config.cwd) }),
  );
}

export function selectSuite(
  suite: Suite,
  options: {
    readonly repoRoot?: string;
    readonly baseRef?: string;
    readonly changedFiles?: readonly string[];
  } = {},
): SuiteSelection {
  const repoRoot = options.repoRoot ?? root;
  const config = SUITES[suite];
  const baseRef =
    options.baseRef ?? process.env["SELECT_BASE"] ?? "origin/main";
  const mergeBase = git(repoRoot, "merge-base", baseRef, "HEAD");
  const changed =
    options.changedFiles ??
    git(repoRoot, "diff", "--name-only", mergeBase)
      .split("\n")
      .filter((line) => line !== "");
  const widened = changed.find((file) => widensSuite(file));
  if (widened !== undefined) {
    return {
      suite,
      full: true,
      widenReason: widened,
      files: [],
      needsAuthzenVectors: needsAuthzenVectors(suite, true, [], changed),
    };
  }
  const selected =
    options.changedFiles === undefined
      ? listChanged(config, mergeBase, repoRoot)
      : selectFilesForPaths(config, options.changedFiles, repoRoot);
  if (
    changed.length > 0 &&
    (options.changedFiles === undefined || selected.size > 0)
  ) {
    for (const file of alwaysPatternFiles(config, repoRoot)) {
      selected.add(file);
    }
  }
  const files = [...selected].toSorted();
  return {
    suite,
    full: false,
    widenReason: null,
    files,
    needsAuthzenVectors: needsAuthzenVectors(suite, false, files, changed),
  };
}

// Tests import `permdock` by name, which resolves to dist/, so build it first the way
// `turbo run test` does through `^build`. A cache hit makes this cheap.
function build(): number {
  const result = spawnSync(
    "pnpm",
    [
      "exec",
      "turbo",
      "run",
      "build",
      "--filter=permdock",
      "--output-logs=errors-only",
    ],
    { cwd: root, stdio: "inherit" },
  );
  return result.status ?? 1;
}

function ensureAuthzenVectors(): number {
  if (existsSync(path.join(root, AUTHZEN_FIXTURES_DIR))) {
    return 0;
  }
  const result = spawnSync("pnpm", ["run", "authzen:vectors"], {
    cwd: root,
    stdio: "inherit",
  });
  return result.status ?? 1;
}

function run(selection: SuiteSelection): number {
  const config = SUITES[selection.suite];
  const built = build();
  if (built !== 0) {
    return built;
  }
  if (selection.needsAuthzenVectors) {
    const vectors = ensureAuthzenVectors();
    if (vectors !== 0) {
      return vectors;
    }
  }
  const args = ["exec", "vitest", "run", "--coverage.enabled=false"];
  if (config.project !== null) {
    args.push("--project", config.project);
  }
  args.push(...selection.files);
  const result = spawnSync("pnpm", args, {
    cwd: path.join(root, config.cwd),
    stdio: "inherit",
  });
  return result.status ?? 1;
}

function main(): number {
  const suite = parseSuite(process.argv[2]);
  const listOnly = process.argv.includes("--list");
  const selection = selectSuite(suite);

  if (selection.full) {
    say(
      `full ${suite} suite: ${selection.widenReason ?? "unknown"} is outside the module graph`,
    );
    return listOnly ? 0 : run(selection);
  }

  say(`${suite}: ${String(selection.files.length)} test files selected`);
  if (listOnly) {
    for (const file of selection.files) {
      say(file);
    }
    return 0;
  }
  return selection.files.length === 0 ? 0 : run(selection);
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = main();
}
