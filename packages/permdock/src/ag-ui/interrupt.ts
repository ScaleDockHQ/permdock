import type { ApprovalRequest } from "../approvals/types.ts";
import type {
  AgUiInterrupt,
  AgUiInterruptedRun,
  ApprovalInterruptOptions,
} from "./types.ts";

import { compact, isRecord } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";

const MAX_NOTE_LENGTH = 2000;

/** The answer an interrupt takes when its own requester may confirm it. */
const CONFIRMATION_SCHEMA = {
  type: "object",
  properties: {
    approved: { type: "boolean" },
    note: { type: "string", maxLength: MAX_NOTE_LENGTH },
  },
  required: ["approved"],
  additionalProperties: false,
};

/**
 * A pending approval as an AG-UI 1.0 interrupt. Its `id` is the request's id,
 * never the resume token. `responseSchema` is present only when the grant lets
 * the requester confirm their own call; otherwise another person approves
 * through `approvalsHandler`, and the stream only waits.
 */
export function approvalInterrupt(
  request: ApprovalRequest,
  options: ApprovalInterruptOptions = {},
): AgUiInterrupt {
  if (request.status !== "pending") {
    throw new TypeError(
      "PermDock: approvalInterrupt needs a pending approval request",
    );
  }
  const confirmable =
    request.approvers?.mode === "confirm" ||
    request.approvers?.fallback === "confirm";
  return freezeDeep(
    compact<AgUiInterrupt>({
      id: request.id,
      reason: "approval-required",
      message: options.message ?? request.detail,
      toolCallId: options.toolCallId,
      responseSchema: confirmable ? CONFIRMATION_SCHEMA : undefined,
      expiresAt: request.expiresAt,
      metadata: {
        permdock: {
          permission: request.permission,
          scope: request.scope,
          resource: request.resource,
        },
      },
    }),
  );
}

/**
 * The `RUN_FINISHED` event that pauses a run. Two calls that wait for the same
 * approval share one interrupt, because an interrupt id is unique in a run.
 */
export function interruptedRun(
  run: { readonly threadId: string; readonly runId: string },
  interrupts: readonly AgUiInterrupt[],
): AgUiInterruptedRun {
  const byId = new Map<string, AgUiInterrupt>();
  for (const interrupt of interrupts) {
    if (!byId.has(interrupt.id)) {
      byId.set(interrupt.id, interrupt);
    }
  }
  if (byId.size === 0) {
    throw new TypeError(
      "PermDock: an interrupted run needs at least one interrupt",
    );
  }
  return {
    type: "RUN_FINISHED",
    threadId: run.threadId,
    runId: run.runId,
    outcome: { type: "interrupt", interrupts: [...byId.values()] },
  };
}

/**
 * Whether a resume entry's `payload` says no. Read apart from `confirmationOf`,
 * so a refusal counts even when the rest of the payload is malformed.
 */
export function refusesCall(payload: unknown): boolean {
  return (
    isRecord(payload) &&
    Object.hasOwn(payload, "approved") &&
    payload["approved"] === false
  );
}

/**
 * The verdict in a resume entry's `payload`, or `undefined` for a payload that
 * does not match `responseSchema`.
 */
export function confirmationOf(
  payload: unknown,
):
  | { readonly approved: boolean; readonly note: string | undefined }
  | undefined {
  if (!isRecord(payload)) {
    return undefined;
  }
  const approved = Object.hasOwn(payload, "approved")
    ? payload["approved"]
    : undefined;
  const note = Object.hasOwn(payload, "note") ? payload["note"] : undefined;
  if (
    typeof approved !== "boolean" ||
    (note !== undefined &&
      (typeof note !== "string" || note.length > MAX_NOTE_LENGTH))
  ) {
    return undefined;
  }
  return { approved, note };
}
