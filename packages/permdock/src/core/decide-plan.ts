import type { Decision, DenialReason } from "./decision.ts";
import type { Operation } from "./operations.ts";
import type { DecideOptions, PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";

import { worst } from "./arazzo.ts";
import { compact, isRecord } from "./compact.ts";
import { actorMayCallTool } from "./delegation.ts";
import { freezeDeep } from "./freeze.ts";
import { decideInternalsOf } from "./internals.ts";

/** One call of a plan: an operation by name and the input it would get. */
export type OperationPlanCall = {
  readonly operation: string;
  readonly input?: unknown;
};

export type OperationPlanStep = {
  readonly operation: string;
  /** Absent for a call that names no operation. */
  readonly permission?: Permission;
  readonly decision: Decision;
};

export type OperationPlan = {
  /** The worst step: `denied`, then `approval-required`, then `granted`. */
  readonly outcome: Decision["outcome"];
  readonly steps: readonly OperationPlanStep[];
};

export type DecidePlanOptions = {
  /**
   * Decides every step as a call from a run that has read outside content
   * (`DecideOptions.untrusted`), so an `ApprovalPolicy` with `untrusted: true`
   * applies to the plan as it would to the calls.
   */
  readonly untrusted?: boolean;
};

type Loaded =
  | {
      readonly name: string;
      readonly operation: Operation;
      readonly data: unknown;
    }
  | {
      readonly name: string;
      readonly operation?: Operation;
      readonly refused: DenialReason;
    };

function denied(reason: DenialReason): Decision {
  return {
    outcome: "denied",
    denials: [{ role: null, reason }],
    alternatives: [],
  };
}

async function load(
  permdock: PermDock,
  operations: unknown,
  call: unknown,
): Promise<Loaded> {
  const name =
    isRecord(call) && typeof call["operation"] === "string"
      ? call["operation"]
      : "";
  const operation =
    isRecord(operations) && Object.hasOwn(operations, name)
      ? operations[name]
      : undefined;
  if (!isOperation(operation)) {
    return { name, refused: "undocumented" };
  }
  if (!actorMayCallTool(permdock.subject.actor, name)) {
    return { name, operation, refused: "agent-tool-not-delegated" };
  }
  if (operation.data === undefined) {
    return { name, operation, data: undefined };
  }
  let data: unknown;
  try {
    // SAFETY: isRecord(call) held for name to be an operation's; input is whatever the plan carries.
    data = await operation.data((call as OperationPlanCall).input);
  } catch {
    return { name, operation, refused: "validation" };
  }
  return operation.permission.kind === "instance" &&
    (data === null || data === undefined)
    ? { name, operation, refused: "validation" }
    : { name, operation, data };
}

function isOperation(value: unknown): value is Operation {
  return (
    isRecord(value) &&
    isRecord(value["permission"]) &&
    typeof value["permission"]["key"] === "string" &&
    (value["data"] === undefined || typeof value["data"] === "function")
  );
}

/**
 * Decides every call of a plan as `simulate` would: no limit is consumed, no
 * approval is requested, and a server instance emits one simulate event. Each
 * row is loaded through the operation's `data` and validated as a direct call's
 * is. A call that names no operation in `operations`, a loader that throws and
 * an instance operation without a row are denied. Each step that needs an
 * approval needs its own when the call is made.
 */
export async function decidePlan(
  permdock: PermDock,
  operations: Readonly<Record<string, Operation>>,
  calls: readonly OperationPlanCall[],
  options: DecidePlanOptions = {},
): Promise<OperationPlan> {
  // Anything but `true` leaves the plan trusted: the option is the application's, never a model's.
  const untrusted = isRecord(options) && options.untrusted === true;
  const loaded: Loaded[] = [];
  for (const call of Array.isArray(calls) ? calls : []) {
    // oxlint-disable-next-line no-await-in-loop -- loaders run in plan order, as the calls would
    loaded.push(await load(permdock, operations, call));
  }
  const stepsWith = (
    decide: (
      permission: Permission,
      data: unknown,
      how: Pick<
        DecideOptions,
        "operation" | "trusted" | "boundary" | "untrusted"
      >,
    ) => Decision,
  ): OperationPlanStep[] =>
    loaded.map((step) =>
      compact<OperationPlanStep>({
        operation: step.name,
        permission: step.operation?.permission,
        decision:
          "refused" in step
            ? denied(step.refused)
            : decide(step.operation.permission, step.data, {
                operation: { name: step.name, meta: step.operation.meta ?? {} },
                trusted: false,
                boundary: "tool-args",
                ...(untrusted ? { untrusted: true } : {}),
              }),
      }),
    );
  const internals = decideInternalsOf(permdock);
  // A client instance has no row schemas and no approval policies to apply.
  const steps =
    internals === undefined
      ? stepsWith(
          (permission, data) =>
            permdock.simulate([[permission, data]])[0] ?? denied("unsupported"),
        )
      : internals.simulateWith((decide) => stepsWith(decide));
  return freezeDeep({
    outcome: worst(steps.map((step) => step.decision.outcome)),
    steps,
  });
}
