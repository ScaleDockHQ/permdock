import type { OperationPlan } from "permdock";
import type { ReactNode } from "react";

import { describe } from "permdock";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";

type PlanPreviewProps = {
  /** What decidePlan answered on the server; `undefined` while it loads. */
  readonly plan: OperationPlan | undefined;
  /** Why the plan could not be decided; shown in place of it. */
  readonly error?: string;
  /** The control that decides the plan again, shown under `error`. */
  readonly retry?: ReactNode;
  /**
   * The control shown for a plan with no steps, such as a link back to the
   * agent.
   */
  readonly start?: ReactNode;
};

const OUTCOMES = {
  granted: { label: "Allowed", variant: "secondary" },
  "approval-required": { label: "Needs approval", variant: "outline" },
  denied: { label: "Denied", variant: "destructive" },
} as const;

/**
 * The steps an agent proposes, each with what decidePlan answered for it and
 * the reason for a step that is not allowed. It has no hooks, so it also
 * renders in a Server Component. The preview consumes no limit and requests no
 * approval; every call is decided again when it runs.
 */
export function PlanPreview({ plan, error, retry, start }: PlanPreviewProps) {
  if (error !== undefined) {
    return (
      <Alert variant="destructive">
        <AlertTitle>The plan was not decided</AlertTitle>
        <AlertDescription>
          {error}
          {retry}
        </AlertDescription>
      </Alert>
    );
  }
  if (plan === undefined) {
    return (
      <div aria-busy className="grid gap-2">
        <Skeleton className="h-5 w-full" />
        <Skeleton className="h-5 w-full" />
        <Skeleton className="h-5 w-3/4" />
      </div>
    );
  }
  if (plan.steps.length === 0) {
    return (
      <div className="grid justify-items-start gap-2">
        <p className="text-sm text-muted-foreground">The plan has no steps.</p>
        {start}
      </div>
    );
  }
  return (
    <ol className="grid gap-2">
      {plan.steps.map((step, index) => {
        const outcome = OUTCOMES[step.decision.outcome];
        return (
          // oxlint-disable-next-line react/no-array-index-key -- a plan may call one operation twice, so only the position is unique
          <li key={index} className="grid gap-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm">
                {index + 1}. {step.operation}
              </span>
              <Badge variant={outcome.variant}>{outcome.label}</Badge>
            </div>
            {step.decision.outcome === "granted" ? null : (
              <p className="text-xs text-muted-foreground">
                {
                  describe(
                    step.decision,
                    step.permission === undefined
                      ? undefined
                      : { permission: step.permission },
                  ).detail
                }
              </p>
            )}
          </li>
        );
      })}
    </ol>
  );
}
