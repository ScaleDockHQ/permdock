import type { ActingApproverOptions } from "../approvals/acting.ts";
import type { ApprovalErrorCode } from "../approvals/errors.ts";
import type { ApprovalResumeFailureCause } from "../approvals/types.ts";
import type { Subject } from "../core/subject.ts";

/** An AG-UI 1.0 `Interrupt`. */
export type AgUiInterrupt = {
  readonly id: string;
  readonly reason: string;
  readonly message?: string;
  readonly toolCallId?: string;
  readonly responseSchema?: Readonly<Record<string, unknown>>;
  readonly expiresAt?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
};

/** An AG-UI 1.0 `RunFinishedEvent` with the interrupt outcome. */
export type AgUiInterruptedRun = {
  readonly type: "RUN_FINISHED";
  readonly threadId: string;
  readonly runId: string;
  readonly outcome: {
    readonly type: "interrupt";
    readonly interrupts: readonly AgUiInterrupt[];
  };
};

export type ApprovalInterruptOptions = {
  /** The streamed tool call that waits for the approval. */
  readonly toolCallId?: string;
  /** Replaces the approval's own `detail` as the prompt. */
  readonly message?: string;
};

export type ResumeInterruptsOptions = ActingApproverOptions & {
  /** The authenticated caller of this run, never one named in the input. */
  readonly subject: Subject;
  /**
   * The interrupts the thread waits for, when the backend kept them. One the
   * input does not answer stays `pending`.
   */
  readonly interruptIds?: readonly string[];
  readonly requireDistinctApprover?: boolean;
};

/**
 * Where one interrupt stands. Only `approved` carries the token that resumes
 * the call; it still has to pass a new decision.
 */
export type InterruptAnswer =
  | {
      readonly interruptId: string;
      readonly status: "approved";
      readonly token: string;
    }
  | {
      readonly interruptId: string;
      /** Nobody decided yet; `refusal` says why this caller's answer did not. */
      readonly status: "pending";
      readonly refusal?: ApprovalErrorCode;
    }
  | { readonly interruptId: string; readonly status: "abandoned" }
  | {
      readonly interruptId: string;
      readonly status: "refused";
      readonly cause: Exclude<ApprovalResumeFailureCause, "approval-pending">;
    };
