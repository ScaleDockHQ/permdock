import type { Approver } from "../core/approvers.ts";
import type { ApprovalStage } from "../core/policy-types.ts";
import type { Subject } from "../core/subject.ts";
import type { Instant } from "../core/time.ts";
import type {
  ApprovalCancelMeta,
  ApprovalListFilter,
  ApprovalListQuery,
  ApprovalPage,
  ApprovalRequest,
  ApprovalStore,
  ApprovalSignature,
  ApprovalVerdict,
} from "./types.ts";

import { approverManagerKey, flattenApprovers } from "../core/approvers.ts";
import { compact } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { matchGrantee } from "../core/grantee-match.ts";
import { rootMembershipId } from "../core/subject.ts";
import { dateAt, durationOf } from "../core/time.ts";
import { isApprovalRequirement } from "./approvers-shape.ts";
import { ApprovalError } from "./errors.ts";
import { pageApprovals } from "./page.ts";
import { belongsToTenant } from "./tenancy.ts";
import {
  approvalQuorum,
  approverExcludeKey,
  approverRelationKey,
  DEFAULT_APPROVAL_TTL,
  escalationOpenAt,
  stageEscalationOpenAt,
} from "./types.ts";

/**
 * A request's `approvers`, checked against the approval requirement schema. A
 * store returns what it saved, so a record in any other shape (such as one with
 * `mode: 'sequential'` or a boolean `distinct`) fails closed here.
 */
function storedApprovers(
  request: ApprovalRequest,
): ApprovalRequest["approvers"] {
  if (request.approvers === undefined) {
    return undefined;
  }
  if (!isApprovalRequirement(request.approvers)) {
    throw new Error(
      `PermDock: approval request ${request.id} has approvers that do not match approval-request-v1; it fails closed`,
    );
  }
  return request.approvers;
}

function tenantOf(request: ApprovalRequest): string | undefined {
  return request.subject.principal?.tenant;
}

function holdsRole(subject: Subject, role: string, tenant?: string): boolean {
  const principal = subject.principal;
  if (principal === null) {
    return false;
  }
  if ((principal.roles ?? []).includes(role)) {
    return true;
  }
  for (const membership of principal.memberships ?? []) {
    if (!membership.roles.includes(role)) {
      continue;
    }
    // No cascade: only a membership of the tenant itself makes an approver there.
    if (tenant !== undefined && rootMembershipId(membership) !== tenant) {
      continue;
    }
    return true;
  }
  return false;
}

/**
 * Facts the handler computed for the approver: relation keys held on the row,
 * and permission keys held in the tenant.
 */
type ApproverFacts = {
  readonly relations: ReadonlySet<string>;
  readonly permissions: ReadonlySet<string>;
};

export function matchesApprovers(
  by: Approver | readonly Approver[],
  subject: Subject,
  tenant: string | undefined,
  now: number,
  facts: ApproverFacts,
): boolean {
  const items = flattenApprovers(by);
  if (items.length === 0) {
    return false;
  }
  for (const item of items) {
    if (item.kind === "any-of") {
      if (
        !item.of.some((entry) =>
          matchesApprovers(entry, subject, tenant, now, facts),
        )
      ) {
        return false;
      }
      continue;
    }
    if (item.kind === "permission") {
      if (!facts.permissions.has(item.permission)) {
        return false;
      }
      continue;
    }
    if (item.kind === "role") {
      if (!holdsRole(subject, item.role, tenant)) {
        return false;
      }
      continue;
    }
    if (item.kind === "user") {
      if (subject.principal?.id !== item.id) {
        return false;
      }
      continue;
    }
    if (item.kind === "manager") {
      if (!facts.relations.has(approverManagerKey(item))) {
        return false;
      }
      continue;
    }
    if (item.kind === "relation") {
      if (!facts.relations.has(approverRelationKey(item))) {
        return false;
      }
      continue;
    }
    // A grantee that narrows to rows matches no approver.
    const result = matchGrantee(item, subject, now, undefined);
    if (!result.matched || result.where !== undefined) {
      return false;
    }
  }
  return true;
}

/** Approvals recorded per stage index. */
function stageCounts(
  approvals: readonly ApprovalSignature[] | undefined,
  stages: readonly ApprovalStage[],
): readonly number[] {
  const counts = stages.map(() => 0);
  for (const item of approvals ?? []) {
    if (item.stage !== undefined && item.stage < counts.length) {
      counts[item.stage] = (counts[item.stage] ?? 0) + 1;
    }
  }
  return counts;
}

function isComplete(
  request: ApprovalRequest,
  approvals: readonly ApprovalSignature[],
): boolean {
  const stages = request.approvers?.stages;
  if (stages === undefined) {
    return approvals.length >= approvalQuorum(request);
  }
  const counts = stageCounts(approvals, stages);
  return stages.every(
    (stage, index) => (counts[index] ?? 0) >= (stage.quorum ?? 1),
  );
}

function matchesFilter(
  request: ApprovalRequest,
  filter: ApprovalListFilter,
): boolean {
  if (filter.status !== undefined && request.status !== filter.status) {
    return false;
  }
  if (
    filter.principalId !== undefined &&
    request.subject.principal?.id !== filter.principalId
  ) {
    return false;
  }
  if (
    filter.actorId !== undefined &&
    request.subject.actor?.id !== filter.actorId
  ) {
    return false;
  }
  if (filter.tenant !== undefined && tenantOf(request) !== filter.tenant) {
    return false;
  }
  if (
    filter.session !== undefined &&
    request.subject.session !== filter.session
  ) {
    return false;
  }
  return true;
}

function assertSeparateApprover(
  request: ApprovalRequest,
  by: Subject,
  requireDistinctApprover: boolean,
  otherApprovers?: number,
): { readonly id: string } {
  const principal = by.principal;
  if (principal === null) {
    throw new ApprovalError(
      "approver-unauthenticated",
      "approver must be authenticated",
    );
  }
  if (
    principal.kind === "link" ||
    principal.kind === "feed" ||
    principal.kind === "contact"
  ) {
    throw new ApprovalError(
      "approver-not-eligible",
      "a link, a feed or a contact cannot approve",
    );
  }
  if (by.actor?.kind === "support") {
    throw new ApprovalError(
      "approver-not-eligible",
      "a support session cannot approve",
    );
  }
  if (
    request.subject.actor !== undefined &&
    principal.id === request.subject.actor.id
  ) {
    throw new ApprovalError(
      "approver-is-actor",
      "approver is the actor of this request",
    );
  }
  const wire = storedApprovers(request);
  // The fallback applies only on a directory's answer of exactly zero others.
  const alone = wire?.fallback === "confirm" && otherApprovers === 0;
  const authorize =
    requireDistinctApprover || (wire?.mode !== "confirm" && !alone);
  if (
    authorize &&
    request.subject.principal !== null &&
    principal.id === request.subject.principal.id
  ) {
    throw new ApprovalError(
      "approver-is-principal",
      "approver is the principal of this request",
    );
  }
  if (
    (by.actor !== undefined && !isSystemSubject(by)) ||
    by.delegation !== undefined ||
    principal.kind === "service" ||
    principal.kind === "workload"
  ) {
    throw new ApprovalError(
      "approver-not-eligible",
      "an approver must be a person acting for themselves, not an agent, a delegated token or a service",
    );
  }
  return principal;
}

/**
 * Separation of duties: every `excludes` selector must have been read for the
 * person and not held. A selector missing from `relations` (no source, a failed
 * read, no row id) refuses them.
 */
function assertNotExcluded(
  approvers: NonNullable<ApprovalRequest["approvers"]>,
  relations: ReadonlySet<string>,
): void {
  for (const item of approvers.excludes ?? []) {
    if (!relations.has(approverExcludeKey(item))) {
      throw new ApprovalError(
        "approver-not-eligible",
        "approver holds, or could not be cleared of, a relation the request excludes",
      );
    }
  }
}

function assertNotRepeated(request: ApprovalRequest, id: string): void {
  if (
    (request.approvals ?? []).some(
      (item) => item.by === id || item.onBehalfOf === id,
    )
  ) {
    throw new ApprovalError(
      "approver-repeated",
      "approver has already approved this request",
    );
  }
}

function vouchedRule(verdict: ApprovalVerdict): string | undefined {
  return typeof verdict.vouched === "string" && verdict.vouched !== ""
    ? verdict.vouched
    : undefined;
}

/**
 * Refuses `by` as an approver of `request`, or returns the index of the stage
 * the approval counts for (`undefined` without `stages`). Eligibility is
 * `approvers.by` or, under `stages`, the first incomplete stage (`sequential`)
 * or any incomplete stage (`all`); `approvers.escalation.to` is eligible too
 * once the request has waited `escalation.after`. A principal who already
 * approved is refused, so one person never completes two stages. `relations`
 * are the relation approvers `by` holds on the request's resource (see
 * `ApprovalVerdict.relations`).
 */
export function assertApprover(
  request: ApprovalRequest,
  by: Subject,
  requireDistinctApprover: boolean,
  at?: Instant,
  relations: readonly string[] = [],
  permissions: readonly string[] = [],
  otherApprovers?: number,
): number | undefined {
  const now = dateAt(at);
  const principal = assertSeparateApprover(
    request,
    by,
    requireDistinctApprover,
    otherApprovers,
  );
  const tenant = request.subject.principal?.tenant;
  if (tenant !== undefined && !belongsToTenant(by, tenant)) {
    throw new ApprovalError(
      "approver-not-eligible",
      "approver does not belong to the request tenant",
    );
  }
  assertNotRepeated(request, principal.id);
  const approvers = storedApprovers(request);
  if (approvers === undefined) {
    return undefined;
  }
  const facts: ApproverFacts = {
    relations: new Set(relations),
    permissions: new Set(permissions),
  };
  assertNotExcluded(approvers, facts.relations);
  const instant = now.getTime() / 1000;
  const eligible = (target: Approver | readonly Approver[]): boolean =>
    matchesApprovers(target, by, tenant, instant, facts);
  const stageEscalated = (stage: ApprovalStage): boolean => {
    const openAt = stageEscalationOpenAt(request, stage);
    return (
      stage.escalation !== undefined &&
      openAt !== undefined &&
      now.getTime() >= openAt &&
      eligible(stage.escalation.to)
    );
  };
  const openAt = escalationOpenAt(request);
  const escalated =
    approvers.escalation !== undefined &&
    openAt !== undefined &&
    now.getTime() >= openAt &&
    eligible(approvers.escalation.to);
  const stages = approvers.stages;
  if (stages === undefined) {
    if (escalated || (approvers.by !== undefined && eligible(approvers.by))) {
      return undefined;
    }
    throw new ApprovalError(
      "approver-not-eligible",
      "approver does not hold an eligible role",
    );
  }
  const counts = stageCounts(request.approvals, stages);
  const open = stages.flatMap((stage, index) =>
    (counts[index] ?? 0) < (stage.quorum ?? 1) ? [index] : [],
  );
  const candidates =
    approvers.combine === "sequential" ? open.slice(0, 1) : open;
  for (const index of candidates) {
    const stage = stages[index];
    if (
      stage !== undefined &&
      (escalated || eligible(stage.by) || stageEscalated(stage))
    ) {
      return index;
    }
  }
  throw new ApprovalError(
    "approver-not-eligible",
    approvers.combine === "sequential"
      ? "approver is not eligible for the current stage"
      : "approver is not eligible for an open stage",
  );
}

function isSystemSubject(by: Subject): boolean {
  return by.actor?.kind === "system";
}

/**
 * The request after `verdict`, for a store to persist: a rejection resolves it;
 * an approval is appended to `approvals` and resolves it once there are
 * `approvers.quorum` (default 1). Throws an `ApprovalError` when the request is
 * not pending, has expired or `verdict.by` may not approve it. Stores should
 * write the result only when the stored row is still pending with the same
 * number of approvals, so two approvers racing both count.
 */
export function applyApprovalVerdict(
  request: ApprovalRequest,
  verdict: ApprovalVerdict,
  at?: Instant,
): ApprovalRequest {
  const now = dateAt(at);
  const principal = verdict.by.principal;
  if (principal === null) {
    throw new ApprovalError(
      "approver-unauthenticated",
      "approver must be authenticated",
    );
  }
  if (request.status !== "pending") {
    throw new ApprovalError("approval-not-pending", "approval is not pending");
  }
  if (Date.parse(request.expiresAt) <= now.getTime()) {
    throw new ApprovalError("approval-expired", "approval has expired");
  }
  const vouched = vouchedRule(verdict);
  const behalf = vouched === undefined ? verdict.onBehalfOf : undefined;
  let stage: number | undefined;
  if (
    (verdict.status === "rejected" && isSystemSubject(verdict.by)) ||
    vouched !== undefined
  ) {
    stage = undefined;
  } else if (behalf === undefined) {
    stage = assertApprover(
      request,
      verdict.by,
      false,
      { epochMilliseconds: now.getTime() },
      verdict.relations,
      verdict.permissions,
      verdict.otherApprovers,
    );
  } else {
    const delegate = assertSeparateApprover(request, verdict.by, false);
    const tenant = request.subject.principal?.tenant;
    if (tenant !== undefined && !belongsToTenant(verdict.by, tenant)) {
      throw new ApprovalError(
        "approver-not-eligible",
        "approver does not belong to the request tenant",
      );
    }
    assertNotRepeated(request, delegate.id);
    // The covering delegate is held to the same separation of duties.
    const stored = storedApprovers(request);
    if (stored !== undefined) {
      assertNotExcluded(stored, new Set(verdict.relations ?? []));
    }
    stage = assertApprover(
      request,
      behalf.subject,
      false,
      { epochMilliseconds: now.getTime() },
      behalf.relations ?? [],
      behalf.permissions ?? [],
    );
  }
  if (vouched !== undefined) {
    assertNotRepeated(
      request,
      assertSeparateApprover(request, verdict.by, false).id,
    );
  }
  if (verdict.status === "rejected") {
    return freezeDeep(
      compact<ApprovalRequest>({
        ...request,
        status: "rejected",
        resolvedAt: now.toISOString(),
        resolvedBy: principal.id,
        vouched,
        note: verdict.note ?? request.note,
      }),
    );
  }
  // One approval at a time: the request stays pending until every quorum is met.
  const approvals: readonly ApprovalSignature[] = [
    ...(request.approvals ?? []),
    compact<ApprovalSignature>({
      by: principal.id,
      at: now.toISOString(),
      stage,
      vouched,
      onBehalfOf:
        behalf === undefined ? undefined : behalf.subject.principal?.id,
      delegation: behalf?.delegation,
    }),
  ];
  if (vouched === undefined && !isComplete(request, approvals)) {
    return freezeDeep(
      compact<ApprovalRequest>({
        ...request,
        approvals,
        note: verdict.note ?? request.note,
      }),
    );
  }
  return freezeDeep(
    compact<ApprovalRequest>({
      ...request,
      status: "approved",
      approvals,
      resolvedAt: now.toISOString(),
      resolvedBy: principal.id,
      vouched,
      note: verdict.note ?? request.note,
    }),
  );
}

function rejectPending(
  request: ApprovalRequest,
  meta: ApprovalCancelMeta,
  now: Date,
): ApprovalRequest {
  return freezeDeep(
    compact<ApprovalRequest>({
      ...request,
      status: "rejected",
      resolvedAt: now.toISOString(),
      resolvedBy: `system:${meta.by}`,
      note: meta.note,
    }),
  );
}

export type MemoryApprovalStore = ApprovalStore & { readonly ttl: number };

/** A request a new ask may replace: expired, or past its deadline. */
function isStale(request: ApprovalRequest, now: Date): boolean {
  return (
    request.status === "expired" ||
    Date.parse(request.expiresAt) <= now.getTime()
  );
}

export function memoryApprovalStore(
  options: { readonly ttl?: number; readonly now?: () => Instant } = {},
): MemoryApprovalStore {
  if (options.ttl !== undefined && durationOf(options.ttl) === undefined) {
    throw new RangeError(
      `PermDock: memoryApprovalStore ttl must be a whole number of seconds above 0, got ${String(options.ttl)}`,
    );
  }
  const ttl = options.ttl ?? DEFAULT_APPROVAL_TTL;
  const records = new Map<string, ApprovalRequest>();
  const clock = (at?: Instant): Date => dateAt(at ?? options.now?.());

  const store: MemoryApprovalStore = {
    ttl,
    create(request: ApprovalRequest): void {
      const current = records.get(request.token);
      if (current !== undefined && !isStale(current, clock())) {
        return;
      }
      records.set(request.token, freezeDeep(request));
    },
    get(token: string): ApprovalRequest | null {
      return records.get(token) ?? null;
    },
    getById(id: string): ApprovalRequest | null {
      return records.values().find((request) => request.id === id) ?? null;
    },
    resolve(token: string, verdict: ApprovalVerdict): ApprovalRequest {
      const current = records.get(token);
      if (current === undefined) {
        throw new ApprovalError("approval-not-found", "approval was not found");
      }
      const next = applyApprovalVerdict(current, verdict);
      records.set(token, next);
      return next;
    },
    consume(token: string, at?: Instant): ApprovalRequest | null {
      const now = clock(at);
      const current = records.get(token);
      if (
        current?.status !== "approved" ||
        current.consumedAt !== undefined ||
        Date.parse(current.expiresAt) <= now.getTime()
      ) {
        return null;
      }
      const next = freezeDeep({ ...current, consumedAt: now.toISOString() });
      records.set(token, next);
      return next;
    },
    list(query: ApprovalListQuery): ApprovalPage {
      const matching: ApprovalRequest[] = [];
      for (const request of records.values()) {
        if (matchesFilter(request, query)) {
          matching.push(request);
        }
      }
      return pageApprovals(matching, query);
    },
    expire(at?: Instant): number {
      const now = clock(at);
      let count = 0;
      const instant = now.getTime();
      for (const [token, request] of records) {
        const deadline = Date.parse(request.expiresAt);
        if (request.status !== "pending" && deadline + ttl * 1000 <= instant) {
          records.delete(token);
          continue;
        }
        if (request.status === "pending" && deadline <= instant) {
          records.set(
            token,
            freezeDeep(
              compact<ApprovalRequest>({ ...request, status: "expired" }),
            ),
          );
          count += 1;
        }
      }
      return count;
    },
    cancel(filter: ApprovalListFilter, meta: ApprovalCancelMeta): number {
      const now = clock();
      let count = 0;
      for (const [token, request] of records) {
        if (request.status !== "pending" || !matchesFilter(request, filter)) {
          continue;
        }
        records.set(token, rejectPending(request, meta, now));
        count += 1;
      }
      return count;
    },
  };
  return store;
}
