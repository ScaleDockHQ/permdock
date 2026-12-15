import type { Subject } from "../core/subject.ts";
import type { ApprovalsHandlerOptions } from "./handler.ts";
import type { ApprovalRequest, ApprovalVerdict } from "./types.ts";

import { compact } from "../core/compact.ts";
import { matchDelegation } from "./delegation.ts";
import { countOtherApprovers } from "./directory.ts";
import { ApprovalError, isApprovalError } from "./errors.ts";
import { heldPermissions } from "./permissions.ts";
import { approverRelations } from "./relations.ts";
import { assertApprover } from "./store.ts";

/** Where the eligibility facts of an approver are read. */
export type ActingApproverOptions = Pick<
  ApprovalsHandlerOptions,
  | "relations"
  | "approverDirectory"
  | "permissions"
  | "permdockFor"
  | "approvalDelegations"
  | "subjectFor"
>;

export type ActingApprover =
  | {
      readonly kind: "self";
      readonly relations: readonly string[];
      readonly permissions: readonly string[];
      readonly otherApprovers: number | undefined;
    }
  | {
      readonly kind: "delegated";
      readonly delegation: string;
      readonly delegator: Subject;
      readonly relations: readonly string[];
      readonly permissions: readonly string[];
      /** The covering delegate's own facts, for `excludes`. */
      readonly delegateRelations: readonly string[];
    };

async function factsFor(
  request: ApprovalRequest,
  subject: Subject,
  options: ActingApproverOptions,
): Promise<{
  readonly relations: readonly string[];
  readonly permissions: readonly string[];
}> {
  return {
    relations: await approverRelations(request, subject, options),
    permissions: await heldPermissions(request, subject, options.permdockFor),
  };
}

/**
 * The caller as themselves, or the first delegation that makes them an
 * approver.
 */
export async function actingApprover(
  request: ApprovalRequest,
  subject: Subject,
  requireDistinct: boolean,
  options: ActingApproverOptions,
): Promise<ActingApprover> {
  const facts = await factsFor(request, subject, options);
  try {
    const otherApprovers = await countOtherApprovers(
      request,
      subject,
      options.approverDirectory,
    );
    assertApprover(
      request,
      subject,
      requireDistinct,
      undefined,
      facts.relations,
      facts.permissions,
      otherApprovers,
    );
    return { kind: "self", ...facts, otherApprovers };
  } catch (error) {
    if (!isApprovalError(error) || error.code !== "approver-not-eligible") {
      throw error;
    }
  }
  const match = await matchDelegation(request, subject, {
    ...(options.approvalDelegations === undefined
      ? {}
      : { approvalDelegations: options.approvalDelegations }),
    ...(options.subjectFor === undefined
      ? {}
      : { subjectFor: options.subjectFor }),
    requireDistinct,
    factsFor: (delegator) => factsFor(request, delegator, options),
  });
  if (match === undefined) {
    throw new ApprovalError(
      "approver-not-eligible",
      "approver does not hold an eligible role",
    );
  }
  return {
    kind: "delegated",
    delegation: match.delegation.id,
    delegator: match.delegator,
    relations: match.relations,
    permissions: match.permissions,
    delegateRelations: facts.relations,
  };
}

/** The verdict a store records for an approver `actingApprover` accepted. */
export function actingVerdict(
  acting: ActingApprover,
  verdict: {
    readonly status: ApprovalVerdict["status"];
    readonly by: Subject;
    readonly note: string | undefined;
  },
): ApprovalVerdict {
  return compact<ApprovalVerdict>({
    status: verdict.status,
    by: verdict.by,
    note: verdict.note,
    relations:
      acting.kind === "self" ? acting.relations : acting.delegateRelations,
    permissions: acting.kind === "self" ? acting.permissions : undefined,
    otherApprovers: acting.kind === "self" ? acting.otherApprovers : undefined,
    onBehalfOf:
      acting.kind === "delegated"
        ? {
            subject: acting.delegator,
            delegation: acting.delegation,
            relations: acting.relations,
            permissions: acting.permissions,
          }
        : undefined,
  });
}
