import type { AppData } from "../core/app-data.ts";
import type { Decision } from "../core/decision.ts";
import type { Permission } from "../core/permission-types.ts";
import type { ApprovalRequirement } from "../core/policy-types.ts";
import type { Delegation, Membership, Subject } from "../core/subject.ts";
import type { Instant } from "../core/time.ts";
import type { ApproverDirectory } from "./directory.ts";
import type { ApprovalsHandlerOptions } from "./handler.ts";
import type { PaymentEvidence } from "./payment-evidence.ts";
import type { ApproverRelationsOptions } from "./relations.ts";
import type { StepStore } from "./step-store.ts";
import type {
  ApprovalApprovers,
  ApprovalCancelMeta,
  ApprovalInspectResult,
  ApprovalListFilter,
  ApprovalRequest,
  ApprovalStore,
  ApprovalVerdict,
} from "./types.ts";

import { assertAppData } from "../core/app-data.ts";
import { parseApprovalHeader } from "../core/approval-header.ts";
import { compact } from "../core/compact.ts";
import { describe } from "../core/describe.ts";
import { freezeDeep } from "../core/freeze.ts";
import { dateAt, durationOf, isoAt } from "../core/time.ts";
import { settleWithin } from "../core/timeout.ts";
import { toWireDelegation } from "../core/wire-delegation.ts";
import { countOtherApprovers } from "./directory.ts";
import { ApprovalError } from "./errors.ts";
import { listAllApprovals } from "./page.ts";
import { heldPermissions } from "./permissions.ts";
import { approverRelations } from "./relations.ts";
import { assertApprover } from "./store.ts";
import {
  APPROVAL_HEADER,
  DEFAULT_APPROVAL_TIMEOUT,
  DEFAULT_APPROVAL_TTL,
} from "./types.ts";

function permissionMeta(
  permission:
    | Permission
    | {
        readonly key: string;
        readonly scope: string;
        readonly resource: string;
      },
): { readonly key: string; readonly scope: string; readonly resource: string } {
  return {
    key: permission.key,
    scope: permission.scope,
    resource: permission.resource,
  };
}

export function summarizeSubject(subject: Subject): ApprovalRequest["subject"] {
  const principal = subject.principal;
  return compact<ApprovalRequest["subject"]>({
    principal:
      principal === null
        ? null
        : compact<{
            readonly id: string;
            readonly roles: readonly string[];
            readonly tenant?: string;
          }>({
            id: principal.id,
            roles: principal.roles ?? [],
            tenant: principal.tenant,
          }),
    actor:
      subject.actor === undefined
        ? undefined
        : { id: subject.actor.id, kind: subject.actor.kind },
    session: subject.session,
    delegation: toWireDelegation(
      subject.delegation === undefined
        ? undefined
        : compact<Delegation>({
            scopes: subject.delegation.scopes,
            authorizationDetails: subject.delegation.authorizationDetails,
          }),
    ),
  });
}

/**
 * The window (`meta.ttl`, else the store's `ttl`, else the default) capped by
 * the grant's `approval.ttl`: a grant shortens how long a request stays open,
 * never extends it.
 */
function approvalTtl(
  storeTtl: number | undefined,
  approval: ApprovalRequirement | "human" | undefined,
): number {
  if (storeTtl !== undefined && durationOf(storeTtl) === undefined) {
    throw new RangeError(
      `PermDock: approval ttl must be a whole number of seconds above 0, got ${String(storeTtl)}`,
    );
  }
  const base = storeTtl ?? DEFAULT_APPROVAL_TTL;
  const grant =
    approval === undefined || approval === "human"
      ? undefined
      : durationOf(approval.ttl);
  return grant === undefined ? base : Math.min(base, grant);
}

export async function requestApproval(
  store: ApprovalStore,
  decision: Extract<Decision, { readonly outcome: "approval-required" }>,
  meta: {
    readonly permission:
      | Permission
      | {
          readonly key: string;
          readonly scope: string;
          readonly resource: string;
        };
    readonly resource?: { readonly type: string; readonly id?: string };
    readonly subject: Subject;
    readonly membership?: Membership;
    readonly adapter?: string;
    readonly ttl?: number;
    readonly now?: Instant;
    readonly detail?: string;
    /** What the payer signed, from `paymentEvidence`; it approves nothing. */
    readonly evidence?: readonly PaymentEvidence[];
    /** The application's own data for the request; plain JSON, checked here. */
    readonly x?: AppData;
  },
): Promise<ApprovalRequest> {
  if (meta.x !== undefined) {
    assertAppData(meta.x, "x of an approval request");
  }
  const now = dateAt(meta.now);
  const leaf = permissionMeta(meta.permission);
  const approval = decision.grant.approval;
  const approvers: ApprovalApprovers | undefined =
    approval === undefined || approval === "human"
      ? undefined
      : compact<ApprovalApprovers>({
          by: approval.by,
          combine: approval.combine,
          stages: approval.stages,
          mode: approval.mode,
          fallback: approval.fallback,
          staleOn: approval.staleOn,
          excludes: approval.excludes,
          quorum: approval.quorum,
          escalation: approval.escalation,
        });
  const ttl = approvalTtl(meta.ttl ?? store.ttl, approval);
  const request = freezeDeep(
    compact<ApprovalRequest>({
      v: 1,
      id: globalThis.crypto.randomUUID(),
      token: decision.token,
      permission: leaf.key,
      scope: leaf.scope,
      resource: meta.resource ?? { type: leaf.resource },
      subject: summarizeSubject(meta.subject),
      membership: meta.membership,
      approvers,
      detail: meta.detail ?? describe(decision).detail,
      adapter: meta.adapter,
      createdAt: now.toISOString(),
      expiresAt: isoAt(now.getTime() + ttl * 1000),
      status: "pending",
      fingerprint: decision.fingerprint,
      evidence: meta.evidence,
      x: meta.x,
    }),
  );
  await store.create(request);
  return request;
}

/**
 * Checks `verdict.by` and resolves the request. Relation approvers are read
 * through `options.relations` unless `verdict.relations` is already set.
 */
export async function resolveApproval(
  store: ApprovalStore,
  token: string,
  verdict: ApprovalVerdict,
  options: ApproverRelationsOptions & {
    readonly requireDistinctApprover?: boolean;
    readonly permdockFor?: ApprovalsHandlerOptions["permdockFor"];
    readonly approverDirectory?: ApproverDirectory;
  } = {},
): Promise<ApprovalRequest> {
  const current = await store.get(token);
  if (current === null) {
    throw new ApprovalError("approval-not-found", "approval was not found");
  }
  const relations =
    verdict.relations ??
    (await approverRelations(current, verdict.by, options));
  const permissions =
    verdict.permissions ??
    (await heldPermissions(current, verdict.by, options.permdockFor));
  const otherApprovers =
    verdict.otherApprovers ??
    (await countOtherApprovers(current, verdict.by, options.approverDirectory));
  assertApprover(
    current,
    verdict.by,
    options.requireDistinctApprover === true,
    options.now,
    relations,
    permissions,
    otherApprovers,
  );
  return store.resolve(token, {
    ...verdict,
    relations,
    permissions,
    ...(otherApprovers === undefined ? {} : { otherApprovers }),
  });
}

export async function vouchApproval(
  store: ApprovalStore,
  token: string,
  verdict: {
    readonly status: "approved" | "rejected";
    readonly by: Subject;
    readonly rule: string;
    readonly note?: string;
  },
): Promise<ApprovalRequest> {
  if (typeof verdict.rule !== "string" || verdict.rule === "") {
    throw new TypeError(
      "PermDock: vouchApproval needs the name of the rule that decided the verdict",
    );
  }
  const resolved = await store.resolve(
    token,
    compact<ApprovalVerdict>({
      status: verdict.status,
      by: verdict.by,
      note: verdict.note,
      vouched: verdict.rule,
    }),
  );
  return resolved;
}

export async function inspectApproval(
  store: ApprovalStore,
  token: string,
  at?: Instant,
): Promise<ApprovalInspectResult> {
  const now = dateAt(at).getTime();
  await store.expire({ epochMilliseconds: now });
  const request = await store.get(token);
  if (request === null) {
    return { ok: false, cause: "approval-not-found" };
  }
  if (request.status === "pending") {
    return { ok: false, cause: "approval-pending" };
  }
  if (request.status === "rejected") {
    return { ok: false, cause: "approval-rejected" };
  }
  if (request.consumedAt !== undefined) {
    return { ok: false, cause: "approval-consumed" };
  }
  if (request.status === "expired" || Date.parse(request.expiresAt) <= now) {
    return { ok: false, cause: "approval-expired" };
  }
  return { ok: true, request };
}

/**
 * Inspects `token` and, when it is approved, consumes it so it resumes once. A
 * request opened under a `fingerprint` is consumed only under the same one.
 */
export async function consumeApproval(
  store: ApprovalStore,
  token: string,
  at?: Instant,
  options: { readonly fingerprint?: string | undefined } = {},
): Promise<ApprovalInspectResult> {
  const now = { epochMilliseconds: dateAt(at).getTime() };
  const inspected = await inspectApproval(store, token, now);
  if (!inspected.ok) {
    return inspected;
  }
  if (
    inspected.request.fingerprint !== undefined &&
    inspected.request.fingerprint !== options.fingerprint
  ) {
    return { ok: false, cause: "approval-fingerprint-mismatch" };
  }
  if (typeof store.consume !== "function") {
    return { ok: false, cause: "approval-not-found" };
  }
  const consumed = await store.consume(token, now);
  if (consumed === null) {
    return { ok: false, cause: "approval-consumed" };
  }
  return { ok: true, request: consumed };
}

/**
 * Consumes `request` for `step`, or answers it again when that step already
 * spent it. The step claims the request before it consumes it, so no other step
 * resumes on the same approval, and a request spent outside its claim stays
 * spent.
 */
async function consumeInStep(
  store: ApprovalStore,
  request: ApprovalRequest,
  step: NonNullable<ResumeInput["step"]>,
  how: {
    readonly spent: boolean;
    readonly now: Instant | undefined;
    readonly fingerprint: string | undefined;
  },
): Promise<ApprovalInspectResult> {
  const claim = await step.store.claim(request.id, step.id);
  if (claim.step !== step.id || typeof claim.spent !== "boolean") {
    return { ok: false, cause: "approval-consumed" };
  }
  if (claim.spent) {
    return { ok: true, request };
  }
  if (how.spent) {
    return { ok: false, cause: "approval-consumed" };
  }
  const consumed = await consumeApproval(store, request.token, how.now, {
    fingerprint: how.fingerprint,
  });
  if (consumed.ok) {
    try {
      await step.store.settle(request.id);
    } catch {
      // The approval is spent by this call; without the record a replay denies.
    }
  }
  return consumed;
}

/** The longest delay `setTimeout` keeps; a longer one fires at once. */
const MAX_TIMEOUT = 2_147_483_647;

/**
 * Milliseconds to wait for `store`: the call's `timeout`, else the store's,
 * else `DEFAULT_APPROVAL_TIMEOUT`.
 */
function approvalTimeout(
  store: ApprovalStore,
  timeout: number | undefined,
): number {
  const ms = timeout ?? store.timeout ?? DEFAULT_APPROVAL_TIMEOUT;
  if (!(ms > 0 && ms <= MAX_TIMEOUT)) {
    throw new RangeError(
      `PermDock: approval timeout must be a number of milliseconds above 0 and at most ${String(MAX_TIMEOUT)}, got ${String(ms)}`,
    );
  }
  return ms;
}

const APPROVAL_UNAVAILABLE: Extract<Decision, { readonly outcome: "denied" }> =
  freezeDeep({
    outcome: "denied",
    denials: [{ role: null, reason: "approval-unavailable" }],
    alternatives: [],
  });

function approvalDenied(
  detail: string,
): Extract<Decision, { readonly outcome: "denied" }> {
  return {
    outcome: "denied",
    denials: [{ role: null, reason: "approval", detail }],
    alternatives: [],
  };
}

function staleOnChange(
  decision: Extract<Decision, { readonly outcome: "approval-required" }>,
): boolean {
  const approval = decision.grant.approval;
  return (
    approval !== undefined &&
    approval !== "human" &&
    approval.staleOn === "resource-change"
  );
}

/**
 * True when `token` names a pending or approved request for this permission,
 * resource and principal: the same request, issued while the row had another
 * `version`.
 */
async function isStaleToken(
  store: ApprovalStore,
  token: string,
  input: {
    readonly permission: { readonly key: string };
    readonly resource: { readonly type: string; readonly id?: string };
    readonly subject: Subject;
  },
): Promise<boolean> {
  const principal = input.subject.principal;
  if (principal === null) {
    return false;
  }
  let request: ApprovalRequest | null;
  try {
    request = await store.get(token);
  } catch {
    return false;
  }
  return (
    request !== null &&
    (request.status === "approved" || request.status === "pending") &&
    request.permission === input.permission.key &&
    request.resource.type === input.resource.type &&
    request.resource.id === input.resource.id &&
    request.subject.principal?.id === principal.id
  );
}

/**
 * Applies a resume token to a decision. The token only matters when the
 * decision is `approval-required` and the token is the one this call was
 * issued; otherwise a new approval is requested. A matching token is consumed
 * unless `consume` is `false`, so an approval resumes exactly one call. Under
 * `staleOn: 'resource-change'`, a token issued for an earlier version of the
 * same row denies with `stale-approval`; the next call without it asks again. A
 * store that has not answered within `timeout` denies with
 * `approval-unavailable`; one that throws or rejects makes the call reject.
 */
export async function resumeDecision(input: ResumeInput): Promise<Decision> {
  const { decision, store } = input;
  if (decision.outcome !== "approval-required" || store === undefined) {
    return resumeWith(input);
  }
  const settled = await settleWithin(
    resumeWith(input),
    approvalTimeout(store, input.timeout),
  );
  return settled.done ? settled.value : APPROVAL_UNAVAILABLE;
}

type ResumeInput = {
  readonly decision: Decision;
  readonly permission:
    | Permission
    | {
        readonly key: string;
        readonly scope: string;
        readonly resource: string;
      };
  readonly subject: Subject;
  readonly store: ApprovalStore | undefined;
  readonly resource: { readonly type: string; readonly id?: string };
  readonly adapter: string;
  readonly token: string | undefined;
  /**
   * `false` for checks that do not run the action, such as the decision
   * endpoint.
   */
  readonly consume?: boolean;
  readonly now?: Instant;
  /**
   * Seconds a request this call opens stays open; absent means the store's
   * `ttl`, else `DEFAULT_APPROVAL_TTL`. The grant's `approval.ttl` still caps
   * it.
   */
  readonly ttl?: number;
  /** Recorded on a request this call opens; it approves nothing. */
  readonly evidence?: readonly PaymentEvidence[];
  /**
   * Milliseconds to wait for the store before denying with
   * `approval-unavailable`; absent means the store's `timeout`, else
   * `DEFAULT_APPROVAL_TIMEOUT`.
   */
  readonly timeout?: number;
  /**
   * The step the call belongs to. The approval is spent once, by this step: a
   * repeat under the same `id` resumes again without a second approval, and any
   * other call on that approval denies with `approval-consumed`. `id` must be
   * unique to one execution of the step and the same on its replays; it comes
   * from the application's run state, never from model output.
   */
  readonly step?: { readonly store: StepStore; readonly id: string };
};

async function resumeWith(input: ResumeInput): Promise<Decision> {
  const { decision, store, token } = input;
  if (decision.outcome !== "approval-required") {
    return decision;
  }
  if (token === undefined || token !== decision.token) {
    if (
      store !== undefined &&
      token !== undefined &&
      staleOnChange(decision) &&
      (await isStaleToken(store, token, input))
    ) {
      return {
        outcome: "denied",
        denials: [{ role: null, reason: "stale-approval" }],
        alternatives: [],
      };
    }
    if (store !== undefined) {
      await requestApproval(
        store,
        decision,
        compact({
          permission: input.permission,
          resource: input.resource,
          subject: input.subject,
          adapter: input.adapter,
          ttl: input.ttl,
          evidence: input.evidence,
        }),
      );
    }
    return decision;
  }
  if (store === undefined) {
    return approvalDenied("approval-not-found");
  }
  let inspected: ApprovalInspectResult;
  try {
    inspected = await inspectApproval(store, token, input.now);
    const step = input.consume === false ? undefined : input.step;
    // Only a step may look at a spent request: it may be the one that spent it.
    const spent =
      step !== undefined &&
      !inspected.ok &&
      inspected.cause === "approval-consumed";
    const request = inspected.ok
      ? inspected.request
      : spent
        ? await store.get(token)
        : null;
    if (request !== null) {
      if (
        request.permission !== input.permission.key ||
        (request.resource.id !== undefined &&
          request.resource.id !== input.resource.id) ||
        request.subject.principal?.id !== input.subject.principal?.id
      ) {
        return approvalDenied("approval-mismatch");
      }
      if (
        request.fingerprint !== undefined &&
        request.fingerprint !== decision.fingerprint
      ) {
        return approvalDenied("approval-fingerprint-mismatch");
      }
      if (step !== undefined) {
        inspected = await consumeInStep(store, request, step, {
          spent,
          now: input.now,
          fingerprint: decision.fingerprint,
        });
      } else if (input.consume !== false) {
        inspected = await consumeApproval(store, token, input.now, {
          fingerprint: decision.fingerprint,
        });
      }
    }
  } catch {
    return approvalDenied("approval-not-found");
  }
  if (!inspected.ok) {
    return approvalDenied(inspected.cause);
  }
  const principal = input.subject.principal;
  if (principal === null) {
    return approvalDenied("approval-mismatch");
  }
  return {
    outcome: "granted",
    subject: { ...input.subject, principal },
    matched: decision.grant,
    token: decision.token,
  };
}

const SYSTEM_KIND = "system";

export async function cancelApprovals(
  store: ApprovalStore,
  filter: ApprovalListFilter,
  meta: ApprovalCancelMeta,
): Promise<number> {
  if (store.cancel !== undefined) {
    return store.cancel(filter, meta);
  }
  const pending = await listAllApprovals(store, {
    ...filter,
    status: "pending",
  });
  const by: Subject = {
    principal: { id: `system:${meta.by}`, kind: "service", roles: [] },
    actor: { id: `system:${meta.by}`, kind: SYSTEM_KIND },
    context: {},
  };
  const outcomes = await Promise.all(
    pending.map(async (request): Promise<boolean> => {
      try {
        await store.resolve(
          request.token,
          compact<ApprovalVerdict>({ status: "rejected", by, note: meta.note }),
        );
        return true;
      } catch {
        return false;
      }
    }),
  );
  return outcomes.filter(Boolean).length;
}

/**
 * The token of a `PermDock-Approval` field: one RFC 9651 sf-token Item with no
 * parameters, else `undefined`.
 */
export function readApprovalHeader(
  headers: Headers | { readonly get: (name: string) => string | null },
): string | undefined {
  return parseApprovalHeader(headers.get(APPROVAL_HEADER));
}

export function resumeFromHeader(
  store: ApprovalStore,
  headers: Headers | { readonly get: (name: string) => string | null },
  now?: Instant,
): Promise<ApprovalInspectResult> {
  const token = readApprovalHeader(headers);
  if (token === undefined) {
    return Promise.resolve({ ok: false, cause: "approval-not-found" });
  }
  return inspectApproval(store, token, now);
}

/**
 * The token to resume `decision` with when the caller carries none: the
 * decision's own token when the store holds an approved or rejected request for
 * it, so `resumeDecision` resumes (or denies) the call without the caller
 * passing the token back. The token already binds permission, resource (or the
 * call's data when there is no row id), subject and actor. A pending request
 * counts only with `denyPending: true`, which makes the call deny with
 * `approval-pending` instead of asking again. `undefined` when the decision
 * needs no approval, there is no store, or the store has no unexpired request
 * for the token; a store that throws, or has not answered within its `timeout`,
 * counts as none.
 */
export async function storedApprovalToken(
  store: ApprovalStore | undefined,
  decision: Decision,
  options: {
    readonly denyPending?: boolean;
    readonly now?: Instant;
    /** Milliseconds to wait, as on `resumeDecision`. */
    readonly timeout?: number;
  } = {},
): Promise<string | undefined> {
  if (store === undefined || decision.outcome !== "approval-required") {
    return undefined;
  }
  const now = dateAt(options.now).getTime();
  const ms = approvalTimeout(store, options.timeout);
  try {
    const settled = await settleWithin(
      Promise.resolve(store.get(decision.token)),
      ms,
    );
    if (!settled.done) {
      return undefined;
    }
    const record = settled.value;
    if (
      record === null ||
      (record.status === "pending" && options.denyPending !== true) ||
      record.status === "expired" ||
      Date.parse(record.expiresAt) <= now
    ) {
      return undefined;
    }
    return decision.token;
  } catch {
    return undefined;
  }
}
