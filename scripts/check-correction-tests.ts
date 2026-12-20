// Checks that every `fix:` commit touching source files adds or updates a regression test,
// unless the commit body gives a `No-test-reason:` trailer.
// Usage: node scripts/check-correction-tests.ts [--base origin/main]
import { execFileSync } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";

export interface CommitRecord {
  readonly sha: string;
  readonly subject: string;
  readonly body: string;
  readonly files: readonly string[];
}

export interface CorrectionViolation {
  readonly sha: string;
  readonly subject: string;
  readonly sourceFiles: readonly string[];
}

const ROOT = path.resolve(import.meta.dirname, "..");

const FIX_HEADER = /^fix(?:\([^)]+\))?!?:/u;
const NO_TEST_REASON = /^No-test-reason:\s*\S.{3,}$/mu;
const SOURCE_PATH = /^(?:packages|apps)\/[^/]+\/src\/.*\.(?:[cm]?[jt]sx?)$/u;
const TEST_PATH =
  /(?:^|\/)(?:tests\/|__tests__\/)|\.(?:test|test-d|spec)\.[cm]?[jt]sx?$/u;

export function isFixSubject(subject: string): boolean {
  return FIX_HEADER.test(subject.trim());
}

export function isSourcePath(file: string): boolean {
  return SOURCE_PATH.test(file) && !TEST_PATH.test(file);
}

export function isTestPath(file: string): boolean {
  return TEST_PATH.test(file);
}

export function findCorrectionViolations(
  commits: readonly CommitRecord[],
): readonly CorrectionViolation[] {
  const violations: CorrectionViolation[] = [];
  for (const commit of commits) {
    if (!isFixSubject(commit.subject)) {
      continue;
    }
    const sourceFiles = commit.files.filter((file) => isSourcePath(file));
    if (sourceFiles.length === 0) {
      continue;
    }
    if (commit.files.some((file) => isTestPath(file))) {
      continue;
    }
    if (NO_TEST_REASON.test(commit.body)) {
      continue;
    }
    violations.push({ sha: commit.sha, subject: commit.subject, sourceFiles });
  }
  return violations;
}

function readCommitsSince(
  repoRoot: string,
  baseRef: string,
): readonly CommitRecord[] {
  const range = `${baseRef}..HEAD`;
  const raw = execFileSync(
    "git",
    ["log", "--no-merges", "--format=%H%x1f%s%x1f%b%x1e", range],
    { cwd: repoRoot, encoding: "utf8" },
  );
  const commits: CommitRecord[] = [];
  for (const record of raw.split("\u001E")) {
    const trimmed = record.trim();
    if (trimmed === "") {
      continue;
    }
    const [sha = "", subject = "", body = ""] = trimmed.split("\u001F");
    if (sha === "") {
      continue;
    }
    const files = execFileSync(
      "git",
      ["diff-tree", "--no-commit-id", "--name-only", "-r", sha],
      { cwd: repoRoot, encoding: "utf8" },
    )
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line !== "");
    commits.push({ sha, subject, body, files });
  }
  return commits;
}

function main(): number {
  const baseIndex = process.argv.indexOf("--base");
  const baseRef =
    baseIndex !== -1 && process.argv[baseIndex + 1] !== undefined
      ? (process.argv[baseIndex + 1] ?? "origin/main")
      : "origin/main";
  const commits = readCommitsSince(ROOT, baseRef);
  const violations = findCorrectionViolations(commits);
  if (violations.length > 0) {
    process.stderr.write(
      "The following fix commits touch source files without a regression test (add a test or a `No-test-reason:` trailer):\n",
    );
    for (const item of violations) {
      process.stderr.write(
        `- ${item.sha.slice(0, 9)} ${item.subject} (${item.sourceFiles.join(", ")})\n`,
      );
    }
    return 1;
  }
  process.stdout.write(
    `correction-to-test check ok (${String(commits.length)} commits inspected since ${baseRef})\n`,
  );
  return 0;
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = main();
}
