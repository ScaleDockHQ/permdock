import type { Decision, Denial } from "../decision.ts";
import type { EvalEnv } from "../events.ts";
import type { DecideOptions } from "../permdock.ts";
import type { Permission } from "../permission-types.ts";
import type { Policy } from "../policy-types.ts";
import type { Subject } from "../subject.ts";
import type {
  EvaluationCall,
  EvaluationState,
  HeldSlot,
  Rows,
} from "./state.ts";

import { APPROVAL_POLICY_UNAVAILABLE } from "../approval-state.ts";
import { contactAllows } from "../contact.ts";
import { purposesOf } from "../elevated.ts";
import { isDecisionHeard } from "../events.ts";
import { isDelegatedPermission } from "../grant-conditions.ts";
import { getResource } from "../permission-registry.ts";
import { declaredRoleNames } from "../policy.ts";
import { rowValues, selfRow } from "../row-pair.ts";
import { rootScope, scopeList, subjectForPermission } from "../scopes.ts";
import { narrowSupportSubject } from "../support-tenant.ts";
import { partitionsOf, scopeField } from "../tenancy.ts";
import { tenantAuthenticationDenial } from "../tenant-authentication.ts";
import { epochSeconds, INVALID_NOW } from "../time.ts";
import { allowedDecision } from "./allowed.ts";
import { heldRoles, lacksActor, validatedRows, walkRoleFor } from "./call.ts";
import {
  breakGlassFor,
  candidatesFor,
  evaluateCandidate,
  mergeBreakGlass,
} from "./candidates.ts";
import { deniedNow, deniedWithAlternatives } from "./complete.ts";
import { delegatedAllows, noAllowDecision } from "./post-allow.ts";
import { quotaAllow } from "./quota.ts";

/** Whether `subjectForPermission` returns `given` for every permission. */
function wholeSubject(given: Subject, held: HeldSlot | undefined): boolean {
  if (held?.subject !== given) {
    return false;
  }
  held.whole ??= (given.principal?.memberships ?? []).every(
    (membership) => membership.keep === undefined,
  );
  return held.whole;
}

/**
 * The rows of a check with no row on a `self` resource: the principal's own row
 * for both, which core builds and so does not validate. `undefined` for every
 * other check.
 */
function selfRows(call: EvaluationCall, data: unknown): Rows | undefined {
  const { resource, permission, policy } = call;
  if (
    data !== undefined ||
    permission.kind !== "instance" ||
    resource?.self !== true
  ) {
    return undefined;
  }
  const scopes = scopeList(policy.scopes);
  const root = rootScope(scopes);
  const row = selfRow(
    call.subject.principal,
    resource.id,
    root !== undefined && partitionsOf(resource, scopes).includes(root)
      ? scopeField(resource, root, scopes)
      : undefined,
  );
  return row === undefined ? undefined : { current: row, next: row };
}

/**
 * The tenant's `authentication` rule applied before any grant: the decision's
 * tenant is the row's root-scope id, else the principal's active tenant. It
 * only denies; a rule met adds nothing.
 */
function tenantGate(
  call: EvaluationCall,
  scopes: ReturnType<typeof scopeList>,
  rows: Rows,
): Denial | undefined {
  const rules = call.env.tenantAuthentication;
  const principal = call.subject.principal;
  if (rules === undefined || rules.size === 0 || principal === null) {
    return undefined;
  }
  const root = rootScope(scopes);
  const field =
    root === undefined ? undefined : scopeField(call.resource, root, scopes);
  const read = (row: unknown): string | undefined => {
    if (field === undefined || typeof row !== "object" || row === null) {
      return undefined;
    }
    const value: unknown = Reflect.get(row, field);
    return typeof value === "string" && value !== "" ? value : undefined;
  };
  const tenant =
    read(rows.current) ??
    read(rows.next) ??
    principal.unheldTenant ??
    principal.tenant;
  const rule = tenant === undefined ? undefined : rules.get(tenant);
  return rule === undefined
    ? undefined
    : tenantAuthenticationDenial(rule, principal, call.now);
}

/**
 * One decision, in stages: the call (clock, rows, delegated permission), the
 * subject (held roles, actor), the candidate grants (a matching deny ends
 * here), break-glass, freshness, delegation and contact, the approval and quota
 * of each usable allow, and the decision. Every exit goes through `complete`,
 * which freezes and emits.
 */
export function evaluate(
  policy: Policy,
  given: Subject,
  permission: Permission,
  data: unknown,
  options: DecideOptions,
  env: EvalEnv,
): Decision {
  const startedAt =
    env.emit && isDecisionHeard(env) ? performance.now() : undefined;
  const scopes = scopeList(policy.scopes);
  const call: EvaluationCall = {
    policy,
    given,
    subject: narrowSupportSubject(
      wholeSubject(given, env.held)
        ? given
        : subjectForPermission(given, permission.key),
      scopes,
      given.principal?.unheldTenant ?? given.principal?.tenant,
    ),
    permission,
    options,
    env,
    now: epochSeconds(options.now),
    startedAt,
    resource: getResource(policy.permissions, permission.resource),
    tracer:
      options.explain === true
        ? { evaluated: 0, allows: [], denies: [], skipped: [] }
        : undefined,
    evaluate,
  };

  // The call.
  if (!Number.isFinite(call.now)) {
    return deniedNow(
      { ...call, now: epochSeconds(), current: data },
      { role: null, reason: "validation", detail: INVALID_NOW },
    );
  }
  const rows: ReturnType<typeof validatedRows> =
    selfRows(call, data) ??
    validatedRows(call, data, rowValues(permission, data));
  if (rows.invalid !== undefined) {
    return deniedNow(
      { ...call, current: rows.current },
      { role: null, reason: "validation", detail: rows.invalid },
    );
  }
  const settled = { ...call, current: rows.current };
  const gate = tenantGate(settled, scopes, rows);
  if (gate !== undefined) {
    return deniedNow(settled, gate);
  }
  if (isDelegatedPermission(policy, permission)) {
    return deniedNow(settled, {
      role: null,
      reason: "pdp-unavailable",
      detail: "use permdock/pdp getPermDock",
    });
  }

  // The subject.
  const roles = heldRoles(call, scopes, declaredRoleNames(policy));
  if (lacksActor(call, scopes)) {
    return deniedNow(settled, { role: null, reason: "actor-required" });
  }
  const state: EvaluationState = {
    ...call,
    current: rows.current,
    next: rows.next,
    scopes,
    roles,
    purposes: purposesOf(call.subject),
    walkRole: walkRoleFor(call),
    denials: roles.denials,
    allows: [],
  };

  // The candidate grants; a matching deny ends the call.
  const breakGlass = breakGlassFor(call, scopes);
  for (const candidate of candidatesFor(call)) {
    const decision = evaluateCandidate(state, candidate, breakGlass);
    if (decision !== undefined) {
      return decision;
    }
  }
  mergeBreakGlass(state, breakGlass);
  if (state.allows.length === 0) {
    return noAllowDecision(state);
  }

  // After an allow: freshness, delegation and contact.
  if (
    state.subject.stale === true &&
    (policy.fresh ?? []).includes(permission.key)
  ) {
    return deniedNow(state, { role: null, reason: "stale-credentials" });
  }
  const delegated = delegatedAllows(state);
  if (!Array.isArray(delegated)) {
    return delegated;
  }
  const usable = contactAllows(policy, state.subject, permission, delegated);
  if (usable.length === 0) {
    return deniedWithAlternatives(state, [
      { role: null, reason: "not-delegated" },
    ]);
  }

  // Approval and quota, then the decision.
  if (env.approvalPolicies === "failed") {
    return deniedNow(state, {
      role: null,
      reason: "approval",
      detail: APPROVAL_POLICY_UNAVAILABLE,
    });
  }
  const chosen = quotaAllow(state, usable);
  if ("denials" in chosen) {
    return deniedWithAlternatives(
      state,
      chosen.denials.length > 0 ? chosen.denials : state.denials,
    );
  }
  return allowedDecision(state, chosen.allow, chosen.approval, chosen.quota);
}
