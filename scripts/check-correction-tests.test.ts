import { describe, expect, it } from "vitest";

import type { CommitRecord } from "./check-correction-tests.ts";

import { findCorrectionViolations } from "./check-correction-tests.ts";

describe("correction-to-test violations", () => {
  it("flags fix commits touching source files without a regression test", () => {
    const commits: CommitRecord[] = [
      {
        sha: "1111111111",
        subject: "fix(core): forward internals through wrapper",
        body: "",
        files: ["packages/permdock/src/core/wrap.ts"],
      },
    ];
    expect(findCorrectionViolations(commits)).toStrictEqual([
      {
        sha: "1111111111",
        subject: "fix(core): forward internals through wrapper",
        sourceFiles: ["packages/permdock/src/core/wrap.ts"],
      },
    ]);
  });
});

describe("correction-to-test exemptions", () => {
  it("passes when a regression test, non-fix type, or No-test-reason trailer is present", () => {
    const commits: CommitRecord[] = [
      {
        sha: "2222222222",
        subject: "fix(core): forward internals through wrapper",
        body: "",
        files: [
          "packages/permdock/src/core/wrap.ts",
          "packages/permdock/tests/core/wrapper-parity.test.ts",
        ],
      },
      {
        sha: "3333333333",
        subject: "fix(docs): fix broken link",
        body: "",
        files: ["apps/docs/content/docs/index.mdx"],
      },
      {
        sha: "4444444444",
        subject: "fix(cli): clarify error message",
        body: "No-test-reason: prose-only CLI error formatting",
        files: ["packages/permdock/src/cli/core/errors.ts"],
      },
      {
        sha: "5555555555",
        subject: "refactor(mcp): route imports through agent kit",
        body: "",
        files: ["packages/permdock/src/mcp/create.ts"],
      },
    ];
    expect(findCorrectionViolations(commits)).toStrictEqual([]);
  });
});
