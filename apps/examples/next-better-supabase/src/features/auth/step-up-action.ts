"use server";

import type { Route } from "next";

import { createAuthFlows } from "better-supabase/next/sign-in";
import { redirect } from "next/navigation";

import { bsb } from "../../lib/supabase/server.ts";

/** What the step-up form shows after a failed attempt. */
export interface StepUpState {
  readonly error: string | null;
}

/**
 * Raises the session to `aal2` with a code from the user's authenticator:
 * `verifyMfa` challenges the first verified TOTP factor and commits the new
 * session cookies on this response, so the next request carries `aal: "aal2"`
 * and `amr` with `totp`. PermDock's `supabaseMfa()` grant and the compiled RLS
 * policy (`permdock_assurance_met`) then both pass.
 */
export async function verifyStepUp(
  _previous: StepUpState,
  formData: FormData,
): Promise<StepUpState> {
  const code = formData.get("code");
  const next = formData.get("next");
  if (typeof code !== "string" || !/^\d{6}$/u.test(code)) {
    return { error: "Enter the six-digit code from your authenticator app." };
  }

  const { supabase } = await bsb.context();
  const factors = await supabase.auth.mfa.listFactors();
  const factor = factors.data?.totp[0];
  if (factor === undefined) {
    return { error: "This account has no authenticator to verify with." };
  }

  const result = await createAuthFlows(bsb).verifyMfa({
    factorId: factor.id,
    code,
    next: typeof next === "string" ? next : null,
  });
  if (!result.ok) {
    return { error: "That code didn't work. Try the next one." };
  }
  // SAFETY: verifyMfa returns a same-origin path from `next` or the fallback.
  return redirect(result.data.redirectTo as Route);
}
