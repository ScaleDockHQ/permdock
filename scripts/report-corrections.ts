import { execFileSync } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";

// Weekly repeat-cause grouper over recent `fix:` commits and current suppression counts.
// Usage: node scripts/report-corrections.ts [--since "7 days ago"] [--json]
import type { SuppressionCounts } from "./check-suppression-budget.ts";

import { scanSuppressions } from "./check-suppression-budget.ts";

export interface FixEntry {
  readonly sha: string;
  readonly scope: string;
  readonly subject: string;
}

export interface ScopeGroup {
  readonly scope: string;
  readonly count: number;
  readonly commits: readonly FixEntry[];
}

export interface CorrectionsReport {
  readonly since: string;
  readonly totalFixes: number;
  readonly groups: readonly ScopeGroup[];
  readonly repeatCauses: readonly ScopeGroup[];
  readonly suppressions: SuppressionCounts;
}

const ROOT = path.resolve(import.meta.dirname, "..");

const FIX_SUBJECT = /^fix(?:\(([^)]+)\))?!?:\s*(.+)$/u;

export function parseFixLog(raw: string): readonly FixEntry[] {
  const entries: FixEntry[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (trimmed === "") {
      continue;
    }
    const tab = trimmed.indexOf("\t");
    if (tab === -1) {
      continue;
    }
    const sha = trimmed.slice(0, tab);
    const subject = trimmed.slice(tab + 1);
    const match = FIX_SUBJECT.exec(subject);
    if (match === null) {
      continue;
    }
    entries.push({ sha, scope: match[1] ?? "unscoped", subject });
  }
  return entries;
}

export function groupCorrections(
  entries: readonly FixEntry[],
  since: string,
  suppressions: SuppressionCounts,
): CorrectionsReport {
  const byScope = new Map<string, FixEntry[]>();
  for (const entry of entries) {
    const list = byScope.get(entry.scope) ?? [];
    list.push(entry);
    byScope.set(entry.scope, list);
  }
  const groups: ScopeGroup[] = [...byScope.entries()]
    .map(([scope, commits]: readonly [string, readonly FixEntry[]]) => ({
      scope,
      count: commits.length,
      commits,
    }))
    .toSorted(
      (left: ScopeGroup, right: ScopeGroup) =>
        right.count - left.count || left.scope.localeCompare(right.scope),
    );
  const repeatCauses = groups.filter((group: ScopeGroup) => group.count >= 2);
  return {
    since,
    totalFixes: entries.length,
    groups,
    repeatCauses,
    suppressions,
  };
}

export function formatReport(report: CorrectionsReport): string {
  const lines: string[] = [
    `Corrections report (since ${report.since}): ${String(report.totalFixes)} fix commits across ${String(report.groups.length)} scopes`,
  ];
  if (report.repeatCauses.length > 0) {
    lines.push("Repeat causes (>= 2 fixes in one scope):");
    for (const group of report.repeatCauses) {
      lines.push(`  - ${group.scope} (${String(group.count)}):`);
      for (const commit of group.commits) {
        lines.push(`      ${commit.sha.slice(0, 9)} ${commit.subject}`);
      }
    }
  } else {
    lines.push("Repeat causes: none");
  }
  lines.push(
    `Current suppressions: srcLint=${String(report.suppressions.srcLintDisables)}, testLint=${String(report.suppressions.testLintDisables)}, scriptLint=${String(report.suppressions.scriptLintDisables)}, appLint=${String(report.suppressions.appLintDisables)}, srcTsExpect=${String(report.suppressions.srcTsExpectErrors)}, testTsExpect=${String(report.suppressions.testTsExpectErrors)}`,
  );
  return `${lines.join("\n")}\n`;
}

function main(): number {
  const sinceIndex = process.argv.indexOf("--since");
  const since =
    sinceIndex !== -1 && process.argv[sinceIndex + 1] !== undefined
      ? (process.argv[sinceIndex + 1] ?? "7 days ago")
      : "7 days ago";
  const asJson = process.argv.includes("--json");
  const log = execFileSync(
    "git",
    ["log", "--no-merges", `--since=${since}`, "--format=%H%x09%s"],
    { cwd: ROOT, encoding: "utf8" },
  );
  const entries = parseFixLog(log);
  const scan = scanSuppressions(ROOT);
  const report = groupCorrections(entries, since, scan.counts);
  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(formatReport(report));
  }
  return 0;
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = main();
}
