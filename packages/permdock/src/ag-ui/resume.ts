import type { ApprovalRequest, ApprovalStore } from "../approvals/types.ts";
import type { Subject } from "../core/subject.ts";
import type { InterruptAnswer, ResumeInterruptsOptions } from "./types.ts";

import { actingApprover, actingVerdict } from "../approvals/acting.ts";
import { isApprovalError } from "../approvals/errors.ts";
import { inspectApproval } from "../approvals/helpers.ts";
import { findApprovalById } from "../approvals/page.ts";
import { compact, isRecord } from "../core/compact.ts";
import { confirmationOf } from "./interrupt.ts";

/** Entries one input may carry; each one reads the store. */
const MAX_ENTRIES = 100;

type Entry = { readonly cancelled: boolean; readonly payload: unknown };

/**
 * The readable entries of `RunAgentInput.resume`, by interrupt id. The input is
 * untrusted: anything that is not a `ResumeEntry` is left out, and so is an id
 * answered twice, because the two may disagree.
 */
function entriesOf(resume: unknown): ReadonlyMap<string, Entry> {
  const entries = new Map<string, Entry>();
  const repeated = new Set<string>();
  if (!Array.isArray(resume)) {
    return entries;
  }
  for (const item of resume.slice(0, MAX_ENTRIES)) {
    if (!isRecord(item)) {
      continue;
    }
    const id = item["interruptId"];
    const status = item["status"];
    if (
      typeof id !== "string" ||
      (status !== "resolved" && status !== "cancelled")
    ) {
      continue;
    }
    if (entries.has(id)) {
      repeated.add(id);
    }
    entries.set(id, {
      cancelled: status === "cancelled",
      payload: item["payload"],
    });
  }
  for (const id of repeated) {
    entries.delete(id);
  }
  return entries;
}

/**
 * The caller's own request under `id`. Someone else's is reported like one that
 * does not exist.
 */
async function ownRequest(
  store: ApprovalStore,
  id: string,
  subject: Subject,
): Promise<ApprovalRequest | null> {
  const request = await findApprovalById(store, id);
  return request !== null &&
    subject.principal !== null &&
    request.subject.principal?.id === subject.principal.id
    ? request
    : null;
}

async function answerOf(
  store: ApprovalStore,
  interruptId: string,
  entry: Entry | undefined,
  options: ResumeInterruptsOptions,
): Promise<InterruptAnswer> {
  const request = await ownRequest(store, interruptId, options.subject);
  if (request === null) {
    return { interruptId, status: "refused", cause: "approval-not-found" };
  }
  if (entry?.cancelled === true) {
    return { interruptId, status: "abandoned" };
  }
  const confirmation = confirmationOf(entry?.payload);
  let refusal: Extract<InterruptAnswer, { status: "pending" }>["refusal"];
  if (confirmation !== undefined && request.status === "pending") {
    try {
      const acting = await actingApprover(
        request,
        options.subject,
        options.requireDistinctApprover === true,
        options,
      );
      await store.resolve(
        request.token,
        actingVerdict(acting, {
          status: confirmation.approved ? "approved" : "rejected",
          by: options.subject,
          note: confirmation.note,
        }),
      );
    } catch (error) {
      if (!isApprovalError(error)) {
        throw error;
      }
      refusal = error.code;
    }
  }
  const inspected = await inspectApproval(store, request.token);
  if (inspected.ok) {
    return { interruptId, status: "approved", token: request.token };
  }
  return inspected.cause === "approval-pending"
    ? compact<InterruptAnswer>({ interruptId, status: "pending", refusal })
    : { interruptId, status: "refused", cause: inspected.cause };
}

/**
 * Reads the answers an AG-UI client sent in `RunAgentInput.resume` and says
 * where each approval stands in the store. An answer counts only as the
 * authenticated caller's own verdict, through the eligibility checks of
 * `approvalsHandler`; the input never approves anything by itself. An interrupt
 * without a usable entry is answered from the store alone.
 */
export async function resumeInterrupts(
  store: ApprovalStore,
  resume: unknown,
  options: ResumeInterruptsOptions,
): Promise<readonly InterruptAnswer[]> {
  const entries = entriesOf(resume);
  const ids = new Set(options.interruptIds ?? entries.keys());
  const answers = await Promise.all(
    [...ids].map((id) => answerOf(store, id, entries.get(id), options)),
  );
  return answers;
}
