// Checks that lint suppressions and `@ts-expect-error` directives carry a reason and never grow
// past the recorded baseline in scripts/suppression-budget.json.
// Usage: node scripts/check-suppression-budget.ts [--write]
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export interface SuppressionCounts {
  readonly srcLintDisables: number;
  readonly testLintDisables: number;
  readonly scriptLintDisables: number;
  readonly appLintDisables: number;
  readonly srcTsExpectErrors: number;
  readonly testTsExpectErrors: number;
}

export interface SuppressionFinding {
  readonly file: string;
  readonly line: number;
  readonly kind:
    | "unexplained-disable"
    | "banned-ts-directive"
    | "unexplained-ts-expect-error"
    | "src-ts-expect-error";
  readonly text: string;
}

export interface SuppressionScan {
  readonly counts: SuppressionCounts;
  readonly findings: readonly SuppressionFinding[];
}

interface MutableCounts {
  srcLintDisables: number;
  testLintDisables: number;
  scriptLintDisables: number;
  appLintDisables: number;
  srcTsExpectErrors: number;
  testTsExpectErrors: number;
}

const ROOT = path.resolve(import.meta.dirname, "..");
export const BUDGET_PATH = "scripts/suppression-budget.json";

const SOURCE_FILE = /\.(?:[cm]?[jt]sx?)$/u;

// Generated code and vendored ReUI components carry upstream directives we do not edit by hand.
const SKIP_PATH: readonly RegExp[] = [
  /^\.(?:agents|cursor|claude)\//u,
  /\/routeTree\.gen\.ts$/u,
  /\/generated(?:\.[^/]+)?\.(?:[cm]?[jt]s|d\.ts)$/u,
  /\/generated-schema\.ts$/u,
  /\/src\/(?:lib\/)?supabase\/tables\//u,
  /\/reui\//u,
  /(?:^|\/)(?:dist|\.next|\.source|coverage|node_modules)\//u,
];

const LINT_DISABLE =
  /^\s*(?:\/\/|\/\*)\s*(?:oxlint|eslint)-disable(?:-next-line|-line)?\b(.*)$/u;
const TS_BANNED = /^\s*(?:\/\/|\/\*)\s*@ts-(?:ignore|nocheck)\b/u;
const TS_EXPECT_ERROR = /^\s*(?:\/\/|\/\*)\s*@ts-expect-error\b(.*)$/u;
const COMMENT_LINE = /^\s*(?:\/\/|\/\*|\*)/u;

function shouldSkip(file: string): boolean {
  return (
    !SOURCE_FILE.test(file) ||
    SKIP_PATH.some((rx: Readonly<RegExp>) => rx.test(file))
  );
}

function isTestFile(file: string): boolean {
  return (
    file.startsWith("tests/") ||
    file.includes("/tests/") ||
    /\.(?:test|test-d|spec)\.[cm]?[jt]sx?$/u.test(file)
  );
}

function hasInlineReason(rest: string): boolean {
  const cleaned = rest.replace(/\*\/\s*$/u, "").trim();
  const dashIndex = cleaned.indexOf("--");
  return dashIndex !== -1 && cleaned.slice(dashIndex + 2).trim().length >= 3;
}

function hasPrecedingComment(
  fileLines: readonly string[],
  index: number,
): boolean {
  if (index === 0) {
    return false;
  }
  const previous = (fileLines[index - 1] ?? "").trim();
  if (
    !COMMENT_LINE.test(previous) ||
    LINT_DISABLE.test(previous) ||
    TS_EXPECT_ERROR.test(previous)
  ) {
    return false;
  }
  return previous.replaceAll(/^\/\/|^\/\*|\*\/$/gu, "").trim().length >= 4;
}

function hasTsExpectErrorReason(rest: string): boolean {
  return (
    rest
      .replace(/\*\/\s*$/u, "")
      .replace(/^[:\s-]+/u, "")
      .trim().length >= 3
  );
}

function repositoryFiles(repoRoot: string): readonly string[] {
  return execFileSync(
    "git",
    ["ls-files", "--cached", "--others", "--exclude-standard"],
    { cwd: repoRoot, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  )
    .split("\n")
    .filter((file) => file !== "");
}

type CountKey = keyof SuppressionCounts;

function disableBucketOf(file: string, inTests: boolean): CountKey {
  if (inTests) {
    return "testLintDisables";
  }
  if (file.startsWith("scripts/")) {
    return "scriptLintDisables";
  }
  if (file.startsWith("apps/")) {
    return "appLintDisables";
  }
  return "srcLintDisables";
}

function scanTsExpectError(
  file: string,
  line: string,
  lineNo: number,
  rest: string,
  inTests: boolean,
): {
  readonly bucket: CountKey;
  readonly findings: readonly SuppressionFinding[];
} {
  const findings: SuppressionFinding[] = [];
  if (!hasTsExpectErrorReason(rest)) {
    findings.push({
      file,
      line: lineNo,
      kind: "unexplained-ts-expect-error",
      text: line.trim(),
    });
  }
  if (!inTests) {
    findings.push({
      file,
      line: lineNo,
      kind: "src-ts-expect-error",
      text: line.trim(),
    });
  }
  return {
    bucket: inTests ? "testTsExpectErrors" : "srcTsExpectErrors",
    findings,
  };
}

function scanLine(
  file: string,
  fileLines: readonly string[],
  index: number,
  inTests: boolean,
): {
  readonly bucket: CountKey | null;
  readonly findings: readonly SuppressionFinding[];
} {
  const line = fileLines[index] ?? "";
  const lineNo = index + 1;
  if (TS_BANNED.test(line)) {
    return {
      bucket: null,
      findings: [
        { file, line: lineNo, kind: "banned-ts-directive", text: line.trim() },
      ],
    };
  }
  const tsExpect = TS_EXPECT_ERROR.exec(line);
  if (tsExpect !== null) {
    return scanTsExpectError(file, line, lineNo, tsExpect[1] ?? "", inTests);
  }
  const disable = LINT_DISABLE.exec(line);
  if (disable === null) {
    return { bucket: null, findings: [] };
  }
  const explained =
    hasInlineReason(disable[1] ?? "") || hasPrecedingComment(fileLines, index);
  return {
    bucket: disableBucketOf(file, inTests),
    findings: explained
      ? []
      : [
          {
            file,
            line: lineNo,
            kind: "unexplained-disable",
            text: line.trim(),
          },
        ],
  };
}

export function scanSuppressions(
  repoRoot: string,
  files: readonly string[] = repositoryFiles(repoRoot),
): SuppressionScan {
  const counts: MutableCounts = {
    srcLintDisables: 0,
    testLintDisables: 0,
    scriptLintDisables: 0,
    appLintDisables: 0,
    srcTsExpectErrors: 0,
    testTsExpectErrors: 0,
  };
  const findings: SuppressionFinding[] = [];
  for (const file of files) {
    if (shouldSkip(file)) {
      continue;
    }
    const fullPath = path.join(repoRoot, file);
    if (!existsSync(fullPath)) {
      continue;
    }
    const inTests = isTestFile(file);
    const fileLines = readFileSync(fullPath, "utf8").split("\n");
    for (let index = 0; index < fileLines.length; index += 1) {
      const result = scanLine(file, fileLines, index, inTests);
      if (result.bucket !== null) {
        counts[result.bucket] += 1;
      }
      findings.push(...result.findings);
    }
  }
  return { counts, findings };
}

export function compareBudget(
  counts: SuppressionCounts,
  budget: SuppressionCounts,
): {
  readonly exceeded: readonly string[];
  readonly lowered: readonly string[];
} {
  const keys: readonly (keyof SuppressionCounts)[] = [
    "srcLintDisables",
    "testLintDisables",
    "scriptLintDisables",
    "appLintDisables",
    "srcTsExpectErrors",
    "testTsExpectErrors",
  ];
  const exceeded: string[] = [];
  const lowered: string[] = [];
  for (const key of keys) {
    if (counts[key] > budget[key]) {
      exceeded.push(
        `${key} grew from ${String(budget[key])} to ${String(counts[key])}`,
      );
    } else if (counts[key] < budget[key]) {
      lowered.push(
        `${key} dropped from ${String(budget[key])} to ${String(counts[key])}`,
      );
    }
  }
  return { exceeded, lowered };
}

function main(): number {
  const write = process.argv.includes("--write");
  const scan = scanSuppressions(ROOT);
  const budgetFile = path.join(ROOT, BUDGET_PATH);

  if (scan.findings.length > 0) {
    for (const finding of scan.findings) {
      process.stderr.write(
        `- ${finding.file}:${String(finding.line)} [${finding.kind}] ${finding.text}\n`,
      );
    }
    return 1;
  }

  if (write || !existsSync(budgetFile)) {
    writeFileSync(budgetFile, `${JSON.stringify(scan.counts, null, 2)}\n`);
    process.stdout.write(
      `wrote ${BUDGET_PATH}: ${JSON.stringify(scan.counts)}\n`,
    );
    return 0;
  }

  // SAFETY: scripts/suppression-budget.json is written by this script with SuppressionCounts shape
  const budget = JSON.parse(
    readFileSync(budgetFile, "utf8"),
  ) as SuppressionCounts;
  const { exceeded, lowered } = compareBudget(scan.counts, budget);
  if (exceeded.length > 0) {
    for (const line of exceeded) {
      process.stderr.write(`- suppression budget exceeded: ${line}\n`);
    }
    return 1;
  }
  process.stdout.write(
    `suppression budget ok (${JSON.stringify(scan.counts)})`,
  );
  if (lowered.length > 0) {
    process.stdout.write(
      `; ratchet can tighten (${lowered.join(", ")}) with node scripts/check-suppression-budget.ts --write`,
    );
  }
  process.stdout.write("\n");
  return 0;
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = main();
}
