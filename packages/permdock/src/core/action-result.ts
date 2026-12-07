import type { AccessOutcome } from "./access-outcome.ts";
import type { ProblemDetails } from "./errors.ts";

/**
 * Why a `protectAction` action was refused, where the denial reasons do not
 * say. `read-only-actor`: the actor is `readOnly` and the permission writes, so
 * no role of the user lifts it.
 */
export type ActionRefusalCode = "read-only-actor";

/** What a `protectAction` action resolves to; both members cross to the client. */
export type ActionResult<T> =
  | { readonly ok: true; readonly value: T }
  | {
      readonly ok: false;
      readonly problem: ProblemDetails;
      /**
       * `accessOutcome` of the decision that refused the action. Absent when no
       * decision did (invalid input, a missing row, a failed handler) and when
       * the resource hides the row behind a `404`.
       */
      readonly outcome?: Exclude<AccessOutcome, "granted">;
      readonly code?: ActionRefusalCode;
    };

/**
 * The server action: `approval` is the token of a granted approval request,
 * which resumes an `approval-required` decision.
 */
export type ProtectedAction<T> = (
  input: unknown,
  options?: { readonly approval?: string },
) => Promise<ActionResult<T>>;
