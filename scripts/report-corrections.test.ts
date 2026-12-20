import { describe, expect, it } from "vitest";

import {
  formatReport,
  groupCorrections,
  parseFixLog,
} from "./report-corrections.ts";

describe("weekly corrections report", () => {
  it("groups fix commits by scope and flags repeat causes", () => {
    const raw = [
      "aaaa11111\tfix(rls): escape scope name",
      "bbbb22222\tfeat(mcp): add tool hint",
      "cccc33333\tfix(rls): quote schema in helper",
      "dddd44444\tfix(core): forward internals",
      "eeee55555\tfix: handle empty header",
    ].join("\n");
    const entries = parseFixLog(raw);
    const report = groupCorrections(entries, "7 days ago", {
      srcLintDisables: 10,
      testLintDisables: 4,
      scriptLintDisables: 1,
      appLintDisables: 2,
      srcTsExpectErrors: 0,
      testTsExpectErrors: 12,
    });

    expect(report.totalFixes).toBe(4);
    expect(report.repeatCauses.map((group) => group.scope)).toStrictEqual([
      "rls",
    ]);
    const text = formatReport(report);
    expect(text).toContain("Repeat causes (>= 2 fixes in one scope):");
    expect(text).toContain("rls (2):");
    expect(text).toContain("srcTsExpect=0");
  });
});
