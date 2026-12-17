import type { Condition } from "../conditions/ast.ts";
import type { ApprovalPolicy } from "../core/approval-policies.ts";
import type { Approver } from "../core/approvers.ts";
import type { OperationMeta } from "../core/operations.ts";
import type { Permission } from "../core/permission-types.ts";
import type {
  ApprovalCombine,
  ApprovalMode,
  ApprovalRequirement,
  Policy,
} from "../core/policy-types.ts";
import type { Subject } from "../core/subject.ts";

import { evaluateCondition } from "../conditions/condition-evaluate.ts";
import { normalizeWhere } from "../conditions/normalize.ts";
import { normalizeApproval } from "../core/approval-normalize.ts";
import { approverLeaves, flattenApprovers } from "../core/approvers.ts";
import { scopeList } from "../core/scopes.ts";
import { nowSeconds } from "../core/time.ts";

/**
 * Looks up who the policy can name without a request. `holders` lists the
 * principal ids that hold a permission in the tenant, `roleHolders` the ids
 * that hold a role. Approvers that depend on the request (`manager()`,
 * `relation()`) never resolve here.
 */
export type ApproverResolver = {
  readonly holders?: (
    permission: string,
    tenant: string | undefined,
  ) => readonly string[] | Promise<readonly string[]>;
  readonly roleHolders?: (
    role: string,
    tenant: string | undefined,
  ) => readonly string[] | Promise<readonly string[]>;
};

/** One approver of a stage, as the explanation names it. */
export type ExplainedApprover =
  | { readonly kind: "user"; readonly id: string }
  | { readonly kind: "permission"; readonly permission: string }
  | { readonly kind: "role"; readonly role: string }
  | { readonly kind: "manager"; readonly levels: number }
  | { readonly kind: "relation"; readonly relation: string }
  | { readonly kind: "authenticated" }
  | { readonly kind: "other"; readonly name: string };

export type ExplainedStage = {
  readonly approvers: readonly ExplainedApprover[];
  /** Distinct approvers the stage needs. */
  readonly quorum: number;
  /**
   * The principal ids the policy can name, sorted. Absent when no resolver was
   * given or nothing in the stage could be resolved.
   */
  readonly eligible?: readonly string[];
  /**
   * `false` when part of the stage depends on the request (a manager or a
   * relation) or on an unresolved lookup, so `eligible` is a lower bound.
   */
  readonly complete: boolean;
  /** Who may also approve after `after` seconds. */
  readonly escalation?: {
    readonly after: number;
    readonly approvers: readonly ExplainedApprover[];
  };
};

/**
 * One requirement that applies under a condition. A call falls in the band when
 * its `where` and `check` hold; several bands can apply to one call, and each
 * must be met.
 */
export type ApprovalBand = {
  readonly source: "code" | "data";
  /** The role that owns the code grant; `null` for a top-level grant. */
  readonly role: string | null;
  readonly where?: Condition;
  readonly check?: Condition;
  readonly combine: ApprovalCombine;
  readonly mode: ApprovalMode;
  /** `true` for a plain `approval: 'human'`: any other signed-in person. */
  readonly human: boolean;
  readonly stages: readonly ExplainedStage[];
  /**
   * Present when `call` was passed to `explainApprovalPolicy`: whether the
   * proposed call matches this band's conditions.
   */
  readonly matched?: boolean;
};

export type ApprovalPolicyFinding =
  | {
      readonly code: "no-eligible-approver";
      readonly band: number;
      readonly stage: number;
    }
  | {
      readonly code: "quorum-unreachable";
      readonly band: number;
      readonly stage: number;
      readonly quorum: number;
      readonly eligible: number;
    };

/** A proposed call to match against the approval bands. */
export type ExplainApprovalPolicyCall = {
  /** The proposed row / payload checked against each band's `where` and `check`. */
  readonly data?: unknown;
  /** Optional operation metadata for meta-matched entries. */
  readonly operation?: OperationMeta;
  /** Optional actor making the call. */
  readonly actor?: { readonly kind: string; readonly id?: string };
  /** Optional per-tenant settings for `tenant.settings.<key>` references. */
  readonly tenantSettings?: Readonly<Record<string, unknown>>;
};

export type ApprovalPolicyExplanation = {
  readonly permission: string;
  readonly tenant?: string;
  readonly bands: readonly ApprovalBand[];
  /**
   * Present when `call` was passed: index into `bands` of the first matching
   * approval band, or `null` when no approval band applies to the call.
   */
  readonly matchedBand?: number | null;
  /** Dead ends a person could hit; only stages that resolve completely. */
  readonly findings: readonly ApprovalPolicyFinding[];
};

export type ExplainApprovalPolicyInput = {
  readonly policy: Policy;
  readonly permission: Permission;
  readonly tenant?: string;
  /** Data entries for the tenant, as the `approvalPolicies` source returns. */
  readonly entries?: readonly ApprovalPolicy[];
  readonly resolver?: ApproverResolver;
  /** Proposed call to classify into one of the returned bands. */
  readonly call?: ExplainApprovalPolicyCall;
};

function label(approver: Approver): ExplainedApprover {
  if (approver.kind === "user") {
    return { kind: "user", id: approver.id };
  }
  if (approver.kind === "permission") {
    return { kind: "permission", permission: approver.permission };
  }
  if (approver.kind === "manager") {
    return { kind: "manager", levels: approver.levels ?? 1 };
  }
  if (approver.kind === "role") {
    return { kind: "role", role: approver.role };
  }
  if (approver.kind === "relation") {
    return { kind: "relation", relation: approver.relation };
  }
  if (approver.kind === "authenticated") {
    return { kind: "authenticated" };
  }
  return { kind: "other", name: approver.kind };
}

type Ids = ReadonlySet<string> | null;

async function resolveOne(
  approver: Approver,
  tenant: string | undefined,
  resolver: ApproverResolver | undefined,
): Promise<Ids> {
  if (approver.kind === "user") {
    return new Set([approver.id]);
  }
  if (approver.kind === "permission") {
    const ids = await resolver?.holders?.(approver.permission, tenant);
    return ids === undefined ? null : new Set(ids);
  }
  if (approver.kind === "role") {
    const ids = await resolver?.roleHolders?.(approver.role, tenant);
    return ids === undefined ? null : new Set(ids);
  }
  if (approver.kind === "any-of") {
    const parts = await Promise.all(
      approver.of.map((entry) =>
        resolveAll(
          // SAFETY: an any-of entry is an approver or a list of approvers, as flattenApprovers takes.
          flattenApprovers(entry as Approver | readonly Approver[]),
          tenant,
          resolver,
        ),
      ),
    );
    if (parts.includes(null)) {
      return null;
    }
    return new Set(parts.flatMap((part) => [...(part ?? [])]));
  }
  return null;
}

/** Every item must match, so the ids are an intersection; unknown stays unknown. */
async function resolveAll(
  items: readonly Approver[],
  tenant: string | undefined,
  resolver: ApproverResolver | undefined,
): Promise<Ids> {
  const parts = await Promise.all(
    items.map((item) => resolveOne(item, tenant, resolver)),
  );
  let result: Set<string> | undefined;
  for (const ids of parts) {
    if (ids === null) {
      return null;
    }
    result =
      result === undefined
        ? new Set(ids)
        : new Set([...result].filter((id) => ids.has(id)));
  }
  return result ?? new Set();
}

async function explainStage(
  by: Approver | readonly Approver[],
  quorum: number | undefined,
  escalation: ApprovalRequirement["escalation"],
  tenant: string | undefined,
  resolver: ApproverResolver | undefined,
): Promise<ExplainedStage> {
  const items = flattenApprovers(by);
  const ids = await resolveAll(items, tenant, resolver);
  const approvers = approverLeaves(by).map((item) => label(item));
  const stage: ExplainedStage = {
    approvers,
    quorum: quorum ?? 1,
    complete:
      ids !== null &&
      approverLeaves(by).every(
        (item) => item.kind !== "manager" && item.kind !== "relation",
      ),
    ...(ids === null || resolver === undefined
      ? {}
      : { eligible: [...ids].toSorted() }),
    ...(escalation === undefined
      ? {}
      : {
          escalation: {
            after: escalation.after,
            approvers: approverLeaves(escalation.to).map((item) => label(item)),
          },
        }),
  };
  return stage;
}

async function explainRequirement(
  requirement: "human" | ApprovalRequirement,
  base: Pick<ApprovalBand, "source" | "role" | "where" | "check">,
  tenant: string | undefined,
  resolver: ApproverResolver | undefined,
): Promise<ApprovalBand> {
  if (requirement === "human") {
    return {
      ...base,
      combine: "any",
      mode: "authorize",
      human: true,
      stages: [],
    };
  }
  const stages =
    requirement.stages === undefined
      ? requirement.by === undefined
        ? []
        : [
            await explainStage(
              requirement.by,
              requirement.quorum,
              requirement.escalation,
              tenant,
              resolver,
            ),
          ]
      : await Promise.all(
          requirement.stages.map((stage) =>
            explainStage(
              stage.by,
              stage.quorum,
              stage.escalation,
              tenant,
              resolver,
            ),
          ),
        );
  return {
    ...base,
    combine: requirement.combine ?? "any",
    mode: requirement.mode ?? "authorize",
    human: false,
    stages,
  };
}

function findingsOf(
  bands: readonly ApprovalBand[],
): readonly ApprovalPolicyFinding[] {
  const out: ApprovalPolicyFinding[] = [];
  for (const [band, item] of bands.entries()) {
    for (const [stage, entry] of item.stages.entries()) {
      if (!entry.complete || entry.eligible === undefined) {
        continue;
      }
      if (entry.eligible.length === 0) {
        out.push({ code: "no-eligible-approver", band, stage });
      } else if (entry.eligible.length < entry.quorum) {
        out.push({
          code: "quorum-unreachable",
          band,
          stage,
          quorum: entry.quorum,
          eligible: entry.eligible.length,
        });
      }
    }
  }
  return out;
}

/**
 * Lists the approval requirements on one permission, one band per code grant or
 * data entry that requires approval, with the approvers each stage names and,
 * when `resolver` can tell, the principal ids eligible per stage. A band whose
 * every stage resolves and that has no eligible approver, or fewer than its
 * quorum, is a finding: the request could never be approved. Read only.
 */
export async function explainApprovalPolicy(
  input: ExplainApprovalPolicyInput,
): Promise<ApprovalPolicyExplanation> {
  const { policy, permission, tenant, resolver } = input;
  const key = permission.key;
  const codeBands = await Promise.all(
    policy.grants
      .filter(
        (grant) =>
          grant.effect === "allow" &&
          grant.permission.key === key &&
          grant.approval !== undefined,
      )
      .map((grant) =>
        explainRequirement(
          grant.approval ?? "human",
          {
            source: "code",
            role: grant.role,
            ...(grant.where === undefined ? {} : { where: grant.where }),
            ...(grant.check === undefined ? {} : { check: grant.check }),
          },
          tenant,
          resolver,
        ),
      ),
  );
  const dataBands = await Promise.all(
    (input.entries ?? [])
      .filter(
        (entry) =>
          (entry.permission === undefined || entry.permission === key) &&
          (entry.tenant === undefined || entry.tenant === tenant),
      )
      .flatMap((entry) => {
        const requirement = normalizeApproval(entry.approval, key);
        return requirement === undefined
          ? []
          : [
              explainRequirement(
                requirement,
                {
                  source: "data" as const,
                  role: null,
                  ...(entry.where === undefined
                    ? {}
                    : { where: normalizeWhere(entry.where) }),
                  ...(entry.check === undefined
                    ? {}
                    : { check: normalizeWhere(entry.check) }),
                },
                tenant,
                resolver,
              ),
            ];
      }),
  );
  const rawBands = [...codeBands, ...dataBands];
  const { call } = input;
  if (call === undefined) {
    return {
      permission: key,
      ...(tenant === undefined ? {} : { tenant }),
      bands: rawBands,
      findings: findingsOf(rawBands),
    };
  }
  const scopes = scopeList(policy.scopes);
  const now = nowSeconds() * 1000;
  const subject: Subject = {
    principal: null,
    context: {},
    ...(call.actor === undefined
      ? {}
      : { actor: { kind: call.actor.kind, id: call.actor.id ?? "" } }),
    ...(call.tenantSettings === undefined
      ? {}
      : { tenantSettings: call.tenantSettings }),
  };
  const bandMatches = (band: ApprovalBand): boolean => {
    if (
      band.where !== undefined &&
      !evaluateCondition(band.where, call.data, subject, now, scopes)
    ) {
      return false;
    }
    if (
      band.check !== undefined &&
      !evaluateCondition(band.check, call.data, subject, now, scopes)
    ) {
      return false;
    }
    return true;
  };
  const bands = rawBands.map((band) => ({
    ...band,
    matched: bandMatches(band),
  }));
  const firstMatch = bands.findIndex((band) => band.matched);
  return {
    permission: key,
    ...(tenant === undefined ? {} : { tenant }),
    bands,
    matchedBand: firstMatch === -1 ? null : firstMatch,
    findings: findingsOf(bands),
  };
}
