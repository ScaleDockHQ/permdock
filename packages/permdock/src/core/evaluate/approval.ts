import type { Grant } from "../policy-types.ts";
import type { Allow, EvaluationState } from "./state.ts";

import { tightenApprovalDetailed } from "../approval-policies.ts";
import { decisionTenant } from "../approval-state.ts";

function recordMatched(
  state: EvaluationState,
  matched: readonly string[],
): void {
  if (state.tracer === undefined || matched.length === 0) {
    return;
  }
  if (state.tracer.approvalPolicies === undefined) {
    // SAFETY: tracer is mutable during evaluation; approvalPolicies is lazily initialised.
    (state.tracer as { approvalPolicies?: string[] }).approvalPolicies = [
      ...matched,
    ];
    return;
  }
  state.tracer.approvalPolicies.push(...matched);
}

/**
 * The allow's approval, tightened by code-defined `policy.approvalPolicies`
 * (respecting `grant.exempt`) and any loaded `ApprovalPolicySource` entries.
 */
export function approvalOf(
  state: EvaluationState,
  candidate: Allow,
): Grant["approval"] {
  const codePolicies = state.policy.approvalPolicies;
  const hasCode = codePolicies !== undefined && codePolicies.length > 0;
  const dataPolicies = state.env.approvalPolicies;
  const hasData = dataPolicies !== undefined && dataPolicies !== "failed";
  if (!hasCode && !hasData) {
    return candidate.grant.approval;
  }
  const input = {
    permission: state.permission.key,
    permissionClass: state.permission.meta.class,
    exempt: candidate.grant.exempt,
    tenant: decisionTenant(state.subject, candidate.membership),
    subject: state.subject,
    current: state.current,
    next: state.next,
    now: state.now,
    scopes: state.scopes,
    operation: state.options.operation?.meta,
    untrusted: state.options.untrusted,
  };
  let approval = candidate.grant.approval;
  if (hasCode) {
    const result = tightenApprovalDetailed(approval, codePolicies, input);
    approval = result.approval;
    recordMatched(state, result.matched);
  }
  if (!hasData) {
    return approval;
  }
  if (dataPolicies.tightenDetailed !== undefined) {
    const result = dataPolicies.tightenDetailed(approval, input);
    recordMatched(state, result.matched);
    return result.approval;
  }
  return dataPolicies.tighten(approval, input);
}
