import { describe, expect, it } from "vitest";

import type { ApprovalRequest } from "../../src/approvals/types.ts";
import type { DecisionEvent } from "../../src/core/event-types.ts";
import type {
  AiRecord,
  AiRecordSinkOptions,
} from "../../src/server/ai-record-sink.ts";

import { aiRecordSink } from "../../src/server/ai-record-sink.ts";

const SYSTEM = { name: "screening", version: "3.4.1" };

const decision: DecisionEvent = {
  type: "decision",
  at: "2026-12-15T10:00:00Z",
  outcome: "granted",
  permission: "candidate.rank",
  scope: "candidate:rank",
  resource: { type: "candidate", id: "c_1" },
  subject: {
    principal: { id: "u_1", roles: ["recruiter"] },
    actor: { id: "agent_1", kind: "agent" },
  },
  trusted: true,
  call: "adapter",
};

const request: ApprovalRequest = {
  v: 1,
  id: "apr_1",
  token: "pd1.x",
  permission: "candidate.reject",
  scope: "candidate:reject",
  resource: { type: "candidate", id: "c_1" },
  subject: {
    principal: { id: "u_1", roles: ["recruiter"] },
    actor: { id: "agent_1", kind: "agent" },
  },
  detail: "Reject c_1",
  createdAt: "2026-12-15T10:00:00Z",
  expiresAt: "2026-12-15T11:00:00Z",
  status: "approved",
  resolvedAt: "2026-12-15T10:05:00Z",
  resolvedBy: "u_2",
};

const recorder = (options: Partial<AiRecordSinkOptions> = {}) => {
  const records: AiRecord[] = [];
  return {
    records,
    sink: aiRecordSink({
      system: SYSTEM,
      write: (batch) => {
        records.push(...batch);
      },
      ...options,
    }),
  };
};

describe("AI Act records", () => {
  it("refuses a retention under six months without the law that allows it", () => {
    expect(() => recorder({ retainDays: 183 })).toThrow("at least 184");
    expect(() =>
      recorder({ retainDays: 90, shorterRetentionBasis: " " }),
    ).toThrow("at least 184");
    for (const retainDays of [0, 1.5, Number.NaN]) {
      expect(() =>
        recorder({ retainDays, shorterRetentionBasis: "law" }),
      ).toThrow("whole number");
    }
    expect(() =>
      recorder({ retainDays: 90, shorterRetentionBasis: "national law X" }),
    ).not.toThrow();
  });

  it("refuses a system without a version", () => {
    expect(() =>
      recorder({ system: { name: "screening", version: "" } }),
    ).toThrow("a name and a version");
  });

  it("refuses to record a request nobody has answered", async () => {
    const { sink } = recorder();
    await expect(
      sink.oversight({ ...request, status: "pending" }),
    ).rejects.toThrow("still pending");
  });

  it("lets a failed write fail, so the caller's sink error is reported", async () => {
    const { sink } = recorder({
      write: () => Promise.reject(new Error("disk full")),
    });
    await expect(sink.write([decision])).rejects.toThrow("disk full");
  });

  it("marks a denied, pending or break-glass decision as a risk situation", async () => {
    const { records, sink } = recorder();
    await sink.write([
      { ...decision, outcome: "denied" },
      { ...decision, outcome: "approval-required" },
      {
        ...decision,
        matched: { role: "admin", permission: "x", breakGlass: true },
      },
      decision,
    ]);
    expect(
      records.map((record) => record.purposes.includes("risk")),
    ).toStrictEqual([true, true, true, false]);
  });

  it("dates, names and keeps each decision for six months", async () => {
    const { records, sink } = recorder();
    await sink.write([decision]);
    expect(records).toStrictEqual([
      {
        v: 1,
        id: expect.any(String),
        at: "2026-12-15T10:00:00Z",
        retainUntil: "2027-06-17T10:00:00.000Z",
        system: SYSTEM,
        kind: "decision",
        purposes: ["post-market", "operation"],
        decision,
      },
    ]);
  });

  it("leaves out a person's own calls unless include asks for them", async () => {
    const own: DecisionEvent = {
      ...decision,
      subject: { principal: decision.subject.principal },
    };
    const standard = recorder();
    await standard.sink.write([own]);
    expect(standard.records).toStrictEqual([]);
    const everything = recorder({ include: () => true });
    await everything.sink.write([own]);
    expect(everything.records).toHaveLength(1);
  });

  it("records who approved, and says when nobody did", async () => {
    const { records, sink } = recorder();
    await sink.oversight(request);
    await sink.oversight({
      ...request,
      status: "rejected",
      resolvedBy: "system:ssf",
    });
    const { resolvedAt: _at, resolvedBy: _by, ...unanswered } = request;
    await sink.oversight({ ...unanswered, status: "expired" });
    expect(records).toMatchObject([
      {
        kind: "oversight",
        at: "2026-12-15T10:05:00Z",
        purposes: ["operation"],
        oversight: {
          outcome: "approved",
          human: true,
          by: "u_2",
          principal: "u_1",
          agent: { id: "agent_1" },
        },
      },
      {
        purposes: ["risk", "operation"],
        oversight: { outcome: "rejected", human: false },
      },
      {
        at: "2026-12-15T11:00:00Z",
        oversight: { outcome: "expired", human: false },
      },
    ]);
  });
});
