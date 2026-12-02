"use client";

import { useActionState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

import { verifyStepUp } from "./step-up-action.ts";

/**
 * The code field of the step-up page. The action commits an `aal2` session,
 * then returns to `next`.
 */
export function StepUpForm(props: { readonly next: string }) {
  const [state, submit, pending] = useActionState(verifyStepUp, {
    error: null,
  });
  return (
    <form action={submit} className="flex flex-col gap-3">
      <input type="hidden" name="next" value={props.next} />
      <label htmlFor="step-up-code" className="text-sm font-medium">
        Code from your authenticator app
      </label>
      <Input
        id="step-up-code"
        name="code"
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]{6}"
        maxLength={6}
        required
        aria-invalid={state.error === null ? undefined : true}
        aria-describedby={state.error === null ? undefined : "step-up-error"}
      />
      {state.error === null ? null : (
        <p id="step-up-error" className="text-destructive text-sm">
          {state.error}
        </p>
      )}
      <Button type="submit" disabled={pending} data-testid="step-up-verify">
        Verify
      </Button>
    </form>
  );
}
