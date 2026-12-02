import type { Decision } from "permdock";

/**
 * Whether a denial asks for a stronger session instead of another role: a
 * `supabaseMfa()` or `supabasePasskey()` grantee the session's `aal` or `amr`
 * does not meet (permdock 0.40).
 */
export function needsStepUp(decision: Decision): boolean {
  return (
    decision.outcome === "denied" &&
    decision.denials.some(
      (denial) => denial.reason === "insufficient-user-authentication",
    )
  );
}
