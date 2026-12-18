import type { Decision, Denial } from "../core/decision.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type {
  AutomationOptions,
  StartAutomationResult,
  WorkflowPermDock,
} from "../workflow/create.ts";
import type {
  ApprovalWaiter,
  ApprovalWaitOptions,
} from "../workflow/waiter.ts";

import { freezeDeep } from "../core/freeze.ts";

/**
 * The part of a Workflow SDK `Hook` the waiter reads: awaiting it suspends the
 * run.
 */
export type WorkflowSdkHook = {
  readonly then: PromiseLike<unknown>["then"];
  dispose: () => void;
  /**
   * Suspends the run until the hook is registered. `createHook` alone registers
   * nothing, so a `resumeHook` before this finds no hook.
   */
  getConflict?: () => PromiseLike<unknown>;
};

/** `createHook` from `workflow`; valid only inside a `"use workflow"` function. */
export type WorkflowSdkCreateHook = (options: {
  readonly token: string;
}) => WorkflowSdkHook;

/** `resumeHook` from `workflow/api`. */
export type WorkflowSdkResumeHook = (
  token: string,
  payload: unknown,
) => Promise<unknown>;

/** `sleep` from `workflow`; valid only inside a `"use workflow"` function. */
export type WorkflowSdkSleep = (until: Date) => PromiseLike<unknown>;

/** `start` from `workflow/api`, with the workflow function and its arguments. */
export type WorkflowSdkStart<TArgs extends unknown[], TRun> = (
  workflow: (ticket: string, ...args: TArgs) => Promise<unknown>,
  args: [string, ...TArgs],
) => Promise<TRun>;

export type WorkflowSdkWaiterOptions = {
  readonly createHook: WorkflowSdkCreateHook;
  readonly resumeHook: WorkflowSdkResumeHook;
  /**
   * With `sleep`, a wait ends at the request's `expiresAt`; without it, only a
   * wake ends it.
   */
  readonly sleep?: WorkflowSdkSleep;
  /**
   * Whether the request for `token` is still pending, read after the hook is
   * registered. A `"use step"` function over the approval store: without it, a
   * request decided before the hook registered leaves the run parked until a
   * second wake or the expiry.
   */
  readonly pending?: (token: string) => Promise<boolean>;
  /**
   * Maximum retries when `wake` hits a hook-not-found registration race while
   * the wait may still be registering (default 2).
   */
  readonly wakeRetries?: number;
  /** Delay in milliseconds between registration-race retries (default 50). */
  readonly wakeRetryDelayMs?: number;
};

const HOOK_PREFIX = "permdock:approval:";

function isHookNotFoundError(cause: unknown): boolean {
  if (typeof cause !== "object" || cause === null) {
    return false;
  }
  // SAFETY: narrowed non-null object; every property is checked before use.
  const record = cause as {
    name?: unknown;
    message?: unknown;
    code?: unknown;
    status?: unknown;
    statusCode?: unknown;
  };
  if (record.name === "HookNotFoundError") {
    return true;
  }
  if (
    record.code === "HOOK_NOT_FOUND" ||
    record.status === 404 ||
    record.statusCode === 404
  ) {
    return true;
  }
  return (
    typeof record.message === "string" &&
    record.message.includes("HookNotFoundError")
  );
}

/** The Workflow SDK hook token a run parks on while approval `token` is pending. */
export function approvalHookToken(token: string): string {
  return `${HOOK_PREFIX}${token}`;
}

/**
 * An `ApprovalWaiter` over Workflow SDK hooks. `wait` parks the run on a hook
 * and must run inside the workflow function; `wake` resumes it from an approval
 * handler. The hook carries no verdict: the run decides again from the approval
 * store after it wakes.
 */
export function workflowSdkWaiter(
  options: WorkflowSdkWaiterOptions,
): ApprovalWaiter {
  const {
    createHook,
    resumeHook,
    sleep,
    pending,
    wakeRetries = 2,
    wakeRetryDelayMs = 50,
  } = options;
  return Object.freeze({
    async wait(token: string, waitOptions: ApprovalWaitOptions = {}) {
      const hook = createHook({ token: approvalHookToken(token) });
      try {
        await hook.getConflict?.();
        if (pending !== undefined && !(await pending(token))) {
          return;
        }
        const expiresAt = waitOptions.expiresAt?.epochMilliseconds;
        if (sleep === undefined || expiresAt === undefined) {
          await hook;
          return;
        }
        // The Workflow SDK `sleep` takes a `Date` deadline.
        await Promise.race([hook, sleep(new Date(expiresAt))]);
      } finally {
        hook.dispose();
      }
    },
    async wake(token: string) {
      const hookToken = approvalHookToken(token);
      const attemptWake = async (attempt: number): Promise<void> => {
        try {
          await resumeHook(hookToken, { token });
        } catch (cause) {
          if (!isHookNotFoundError(cause)) {
            throw cause;
          }
          if (attempt >= wakeRetries) {
            return;
          }
          if (wakeRetryDelayMs > 0) {
            await new Promise<void>((resolve) => {
              setTimeout(resolve, wakeRetryDelayMs);
            });
          }
          await attemptWake(attempt + 1);
        }
      };
      await attemptWake(0);
    },
  });
}

export type StartAutomationRunResult<TRun> =
  | (Extract<StartAutomationResult, { readonly outcome: "started" }> & {
      readonly workflowRun: TRun;
    })
  | Extract<StartAutomationResult, { readonly outcome: "denied" }>;

/**
 * Starts automation `id` and, when PermDock grants it, the Workflow SDK run
 * that executes it, with the run ticket as the workflow's first argument. A
 * denied start starts nothing.
 */
export async function startAutomation<TArgs extends unknown[], TRun>(
  workflow: Pick<WorkflowPermDock, "start">,
  start: WorkflowSdkStart<TArgs, TRun>,
  run: (ticket: string, ...args: TArgs) => Promise<unknown>,
  id: string,
  args: TArgs,
  options?: AutomationOptions,
): Promise<StartAutomationRunResult<TRun>> {
  const started = await workflow.start(id, options);
  if (started.outcome !== "started") {
    return started;
  }
  const workflowRun = await start(run, [started.ticket, ...args]);
  return Object.freeze({ ...started, workflowRun });
}

function hookDenied(): Decision {
  const denial: Denial = {
    role: null,
    reason: "validation",
    detail: { cause: "hook-unavailable" },
  };
  return freezeDeep({
    outcome: "denied" as const,
    denials: [denial],
    alternatives: [],
  });
}

/**
 * Resumes hook `token` with `payload` only when `caller` is granted
 * `permission` on `row`. A token alone never resumes a run. A hook that is gone
 * or a resume that throws denies with `validation`.
 */
export async function authorizeHook(
  resumeHook: WorkflowSdkResumeHook,
  caller: PermDock,
  permission: Permission,
  row: unknown,
  token: string,
  payload: unknown,
): Promise<Decision> {
  const decision = caller.decide(permission, row);
  if (decision.outcome !== "granted") {
    return decision;
  }
  try {
    await resumeHook(token, payload);
  } catch {
    return hookDenied();
  }
  return decision;
}
