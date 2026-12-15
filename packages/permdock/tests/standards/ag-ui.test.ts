import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

import type { ApprovalRequest } from "../../src/approvals/index.ts";

import { approvalInterrupt, interruptedRun } from "../../src/ag-ui/index.ts";
import { standardsFixture } from "./fixtures.ts";

const schema = standardsFixture("ag-ui-1.0.schema.json");
const ajv = new Ajv2020({ strict: false, allErrors: true });
ajv.addSchema(schema);
const validate = ajv.getSchema(`${String(schema["$id"])}#RunFinishedEvent`);

const request: ApprovalRequest = {
  v: 1,
  id: "apr_1",
  token: "pd1.token",
  permission: "payment.send",
  scope: "payment:send",
  resource: { type: "payment", id: "p1" },
  subject: { principal: { id: "u_ada", roles: ["member"] } },
  approvers: { mode: "confirm" },
  detail: "payment.send requires approval.",
  createdAt: "2026-12-15T09:00:00.000Z",
  expiresAt: "2026-12-15T10:00:00.000Z",
  status: "pending",
};

describe("AG-UI 1.0", () => {
  it("emits a RUN_FINISHED event with the interrupt outcome the schema accepts", () => {
    const event = interruptedRun({ threadId: "t1", runId: "r1" }, [
      approvalInterrupt(request, { toolCallId: "call-1" }),
    ]);
    expect(validate?.(event)).toBe(true);
    expect(validate?.({ ...event, outcome: { type: "interrupt" } })).toBe(
      false,
    );
  });

  it("names the approval and its expiry on the interrupt", () => {
    expect(approvalInterrupt(request, { toolCallId: "call-1" })).toMatchObject({
      id: "apr_1",
      reason: "approval-required",
      toolCallId: "call-1",
      expiresAt: "2026-12-15T10:00:00.000Z",
    });
  });
});
