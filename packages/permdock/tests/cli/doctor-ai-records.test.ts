import { describe, expect, it } from "vitest";

import { pd168 } from "../../src/cli/doctor/ai-records.ts";

const SINK = `import { aiRecordSink } from "permdock/server";
export const sink = aiRecordSink({ system, write });
`;
const APPROVALS = `import { approvalsHandler } from "permdock/approvals";
export const handler = approvalsHandler({ store });
`;
const OVERSIGHT = `export const done = (request) => sink.oversight(request);\n`;

describe("PD168 AI Act records", () => {
  it("reports a project that records no decision, also when a comment names the sink", () => {
    const findings = pd168([
      { file: "a.ts", text: "// aiRecordSink is planned\nexport {};\n" },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ code: "PD168", severity: "error" });
  });

  it("warns when approvals are answered and never recorded", () => {
    const findings = pd168([
      { file: "sink.ts", text: SINK },
      { file: "approvals.ts", text: APPROVALS },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ code: "PD168", severity: "warning" });
  });

  it("stays quiet once both are recorded, and without approvals", () => {
    expect(pd168([{ file: "sink.ts", text: SINK }])).toStrictEqual([]);
    expect(
      pd168([
        { file: "sink.ts", text: SINK },
        { file: "approvals.ts", text: APPROVALS },
        { file: "done.ts", text: OVERSIGHT },
      ]),
    ).toStrictEqual([]);
  });
});
