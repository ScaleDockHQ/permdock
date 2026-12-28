import type { Condition } from "../conditions/ast.ts";
import type { AuthEvent } from "./event-types.ts";
import type { OperationRisk } from "./operation-risks.ts";
import type { OperationEffect, OperationMeta } from "./operations.ts";
import type {
  ApprovalOption,
  ApprovalRequirement,
  ApprovalStage,
  Grant,
  Policy,
} from "./policy-types.ts";
import type { Scope } from "./scopes.ts";
import type { PrincipalKind, Subject } from "./subject.ts";

import { evaluateCondition } from "../conditions/condition-evaluate.ts";
import { normalizeWhere } from "../conditions/normalize.ts";
import {
  assertApprovalRelations,
  normalizeApproval,
} from "./approval-normalize.ts";
import { compact, isRecord } from "./compact.ts";
import { authenticated } from "./grantee.ts";
import { isOperationRisk, OPERATION_RISKS } from "./operation-risks.ts";
import { isOperationEffect } from "./operations.ts";
import { findPermission } from "./permission-registry.ts";
import { isPortableCondition } from "./portable-condition.ts";
import { isThenable } from "./thenable.ts";
import { durationOf } from "./time.ts";

/**
 * One approval requirement kept as data, for a tenant or the whole platform. It
 * adds to what the code requires and never removes a requirement.
 */
export type ApprovalPolicy = {
  /**
   * Optional stable name for this entry. Reported in `Trace.approvalPolicies`
   * and `explain()`, and referenced by grant `exempt: [<name>]` for policies
   * declared in `definePolicy`.
   */
  readonly name?: string;
  /**
   * The permission key; a former key from `renamed` resolves. Absent: every
   * permission, which needs `risk`, `effects`, `tags`, `classes`, or
   * `principals`.
   */
  readonly permission?: string;
  /**
   * Matches a permission whose `meta.class` is one of these; works even when
   * the call names no operation.
   */
  readonly classes?: readonly string[];
  /**
   * Matches an operation call whose `meta.risk` is one of these, or with `{ min
   * }` is that level or a higher one in `OPERATION_RISKS` order; a call that
   * names no operation, or an operation without a risk, never matches.
   */
  readonly risk?: readonly OperationRisk[] | { readonly min: OperationRisk };
  /**
   * Matches an operation call whose `meta.effects` includes one of these; a
   * call that names no operation never matches.
   */
  readonly effects?: readonly OperationEffect[];
  /**
   * Matches an operation call whose `meta.tags` includes one of these; a call
   * that names no operation never matches.
   */
  readonly tags?: readonly string[];
  /** Absent: every tenant. */
  readonly tenant?: string;
  /**
   * Actor kinds it applies to (`['agent']`); absent: every call (unless
   * `principals` is set). A call without an actor never matches a list.
   */
  readonly actors?: readonly string[];
  /**
   * Principal kinds it applies to (`['service']`); matches `subject.kind`.
   * Combined with `actors` by disjunction so one policy can cover both agent
   * actors and API-key service principals.
   */
  readonly principals?: readonly PrincipalKind[];
  /**
   * `true` matches only a call decided with `untrusted: true`: an agent run
   * that has read content from outside the application. Absent: every call.
   */
  readonly untrusted?: true;
  /**
   * A portable condition over the row; instance permissions only, since a
   * collection action has no row.
   */
  readonly where?: Condition;
  /** A portable condition over the call's input (the proposed row). */
  readonly check?: Condition;
  /**
   * The same shape as `allow(..., { approval })`. An `escalation` here widens
   * only this entry's stages, never the code's.
   */
  readonly approval: ApprovalOption;
};

/**
 * Data-driven approval requirements, a subject input like `CustomRoleSource`:
 * read once per instance for the subject's tenants (entries without a tenant
 * always apply). A throw, a rejected promise or an invalid entry denies every
 * call an allow would otherwise permit.
 */
export type ApprovalPolicySource = {
  /** Names the implementation in errors and events. */
  readonly name?: string;
  approvalPoliciesFor: (query: {
    readonly tenants: readonly string[];
  }) => readonly ApprovalPolicy[] | Promise<readonly ApprovalPolicy[]>;
};

/**
 * The denial detail when an `ApprovalPolicySource` fails: every call an allow
 * would grant denies with reason `approval`.
 */

/**
 * The in-process `ApprovalPolicySource`, usable directly as the
 * `approvalPolicies` option: it is the source and its feature at once.
 */
export function memoryApprovalPolicySource(
  policies: readonly ApprovalPolicy[],
): ApprovalPolicySource & ApprovalPolicies {
  const entries = [...policies];
  const source: ApprovalPolicySource = {
    approvalPoliciesFor(query: {
      readonly tenants: readonly string[];
    }): readonly ApprovalPolicy[] {
      return entries.filter(
        (entry) =>
          entry.tenant === undefined || query.tenants.includes(entry.tenant),
      );
    },
  };
  return Object.freeze({ ...source, ...approvalPolicies(source) });
}

/** An entry checked against the policy and ready to match. */
export type LoadedApprovalPolicy = {
  readonly name?: string;
  readonly permission?: string;
  readonly classes?: ReadonlySet<string>;
  readonly risk?: ReadonlySet<OperationRisk>;
  readonly effects?: ReadonlySet<OperationEffect>;
  readonly tags?: ReadonlySet<string>;
  readonly tenant?: string;
  readonly actors?: ReadonlySet<string>;
  readonly principals?: ReadonlySet<PrincipalKind>;
  readonly untrusted?: true;
  readonly where?: Condition;
  readonly check?: Condition;
  readonly approval: NonNullable<Grant["approval"]>;
  /** True only for entries declared in `definePolicy({ approvalPolicies })`. */
  readonly fromCode?: true;
};

/** `"failed"`: the source threw or returned something that cannot be applied. */
/** What `tightenApproval` reads besides the code's approval. */
export type TightenInput = Parameters<typeof tightenApproval>[2];

/** Result of tightening approval with the names of policies that matched. */
export type TightenResult = {
  readonly approval: Grant["approval"];
  readonly matched: readonly string[];
};

/**
 * Approval policies loaded for an instance: the tightening the evaluator
 * applies to each allow, or `"failed"` when the source threw or returned an
 * invalid entry (every allow then denies).
 */
export type LoadedApprovalPolicies =
  | {
      readonly tighten: (
        code: Grant["approval"],
        input: TightenInput,
      ) => Grant["approval"];
      readonly tightenDetailed?: (
        code: Grant["approval"],
        input: TightenInput,
      ) => TightenResult;
    }
  | "failed";

/**
 * Approval policies kept as data, as an instance option: `approvalPolicies:
 * approvalPolicies(source)`. The loading and tightening code ships only with an
 * app that imports this function.
 */
export type ApprovalPolicies = {
  readonly feature: "approval-policies";
  readonly load: (
    policy: Policy,
    tenants: readonly string[],
    auth: AuthEvent[],
  ) => LoadedApprovalPolicies | Promise<LoadedApprovalPolicies>;
};

export function approvalPolicies(
  source: ApprovalPolicySource,
): ApprovalPolicies {
  return Object.freeze({
    feature: "approval-policies" as const,
    load: (policy: Policy, tenants: readonly string[], auth: AuthEvent[]) =>
      approvalPoliciesFor(policy, source, tenants, auth),
  });
}

function isStringList(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) && value.every((item) => typeof item === "string")
  );
}

/**
 * Why an `ApprovalPolicy` entry does not load. `unknown-permission`: the policy
 * declares no such key (the entry applies to nothing). `invalid`: a field has
 * the wrong shape or the approval option does not normalise.
 * `where-on-collection`: `where` reads a row, which a collection action never
 * has, so the entry could never match; use `check` over the input.
 * `stale-on-without-version`: `staleOn` needs an instance permission whose
 * resource declares `version`.
 */
export type ApprovalPolicyProblem =
  | "unknown-permission"
  | "invalid"
  | "where-on-collection"
  | "stale-on-without-version";

export type ApprovalPolicyValidation =
  | { readonly ok: true }
  | { readonly ok: false; readonly problem: ApprovalPolicyProblem };

type Checked =
  | { readonly entry: LoadedApprovalPolicy }
  | { readonly problem: ApprovalPolicyProblem };

const PRINCIPAL_KINDS: ReadonlySet<string> = new Set([
  "user",
  "service",
  "workload",
  "link",
  "feed",
  "contact",
]);

function isPrincipalKind(value: unknown): value is PrincipalKind {
  return typeof value === "string" && PRINCIPAL_KINDS.has(value);
}

function isTag(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function metaList<T>(
  value: unknown,
  is: (item: unknown) => item is T,
): ReadonlySet<T> | undefined | "invalid" {
  if (value === undefined) {
    return undefined;
  }
  if (!Array.isArray(value) || value.length === 0 || !value.every(is)) {
    return "invalid";
  }
  return new Set(value);
}

/** `risk` as the set of levels it matches: a list, or `{ min }` and above. */
function riskSet(
  value: unknown,
): ReadonlySet<OperationRisk> | undefined | "invalid" {
  if (!isRecord(value)) {
    return metaList(value, isOperationRisk);
  }
  const min = Object.hasOwn(value, "min") ? value["min"] : undefined;
  if (Object.keys(value).length !== 1 || !isOperationRisk(min)) {
    return "invalid";
  }
  return new Set(OPERATION_RISKS.slice(OPERATION_RISKS.indexOf(min)));
}

/**
 * An entry with no permission, matched on classes, operation meta, or
 * principals.
 */
function checkMetaOnly(
  raw: Readonly<Record<string, unknown>>,
  name: string | undefined,
  classes: ReadonlySet<string> | undefined,
  risk: ReadonlySet<OperationRisk> | undefined,
  effects: ReadonlySet<OperationEffect> | undefined,
  tags: ReadonlySet<string> | undefined,
  principals: ReadonlySet<PrincipalKind> | undefined,
): Checked {
  const { tenant, actors, where, check, approval } = raw;
  if (
    (classes === undefined &&
      risk === undefined &&
      effects === undefined &&
      tags === undefined &&
      principals === undefined) ||
    where !== undefined ||
    (tenant !== undefined && typeof tenant !== "string") ||
    (actors !== undefined && !isStringList(actors)) ||
    (check !== undefined && !isPortableCondition(check)) ||
    (approval !== "human" && !isRecord(approval))
  ) {
    return { problem: "invalid" };
  }
  let normalized: Grant["approval"];
  try {
    // SAFETY: approval is "human" or a record; normalizeApproval throws on any field it cannot accept.
    normalized = normalizeApproval(approval as ApprovalOption);
  } catch {
    return { problem: "invalid" };
  }
  if (
    normalized === undefined ||
    (normalized !== "human" && normalized.staleOn !== undefined)
  ) {
    return { problem: "invalid" };
  }
  return {
    entry: compact<LoadedApprovalPolicy>({
      name,
      classes,
      risk,
      effects,
      tags,
      tenant,
      actors: actors === undefined ? undefined : new Set(actors),
      principals,
      untrusted: raw["untrusted"] === true ? true : undefined,
      check: check === undefined ? undefined : normalizeWhere(check),
      approval: normalized,
    }),
  };
}

function checkOne(policy: Policy, raw: unknown): Checked {
  if (!isRecord(raw)) {
    return { problem: "invalid" };
  }
  const rawName = raw["name"];
  if (rawName !== undefined && !isTag(rawName)) {
    return { problem: "invalid" };
  }
  const name = rawName;
  const classes = metaList(raw["classes"], isTag);
  const risk = riskSet(raw["risk"]);
  const effects = metaList(raw["effects"], isOperationEffect);
  const tags = metaList(raw["tags"], isTag);
  const principals = metaList(raw["principals"], isPrincipalKind);
  if (
    classes === "invalid" ||
    risk === "invalid" ||
    effects === "invalid" ||
    tags === "invalid" ||
    principals === "invalid"
  ) {
    return { problem: "invalid" };
  }
  if (raw["untrusted"] !== undefined && raw["untrusted"] !== true) {
    return { problem: "invalid" };
  }
  if (raw["permission"] === undefined) {
    return checkMetaOnly(raw, name, classes, risk, effects, tags, principals);
  }
  if (typeof raw["permission"] !== "string") {
    return { problem: "invalid" };
  }
  const permission = findPermission(policy.permissions, raw["permission"]);
  if (permission === undefined) {
    return { problem: "unknown-permission" };
  }
  const { tenant, actors, where, check, approval } = raw;
  if (
    (tenant !== undefined && typeof tenant !== "string") ||
    (actors !== undefined && !isStringList(actors)) ||
    (where !== undefined && !isPortableCondition(where)) ||
    (check !== undefined && !isPortableCondition(check)) ||
    (approval !== "human" && !isRecord(approval))
  ) {
    return { problem: "invalid" };
  }
  if (where !== undefined && permission.kind !== "instance") {
    return { problem: "where-on-collection" };
  }
  let normalized: Grant["approval"];
  try {
    // SAFETY: approval is "human" or a record; normalizeApproval throws on any field it cannot accept.
    normalized = normalizeApproval(approval as ApprovalOption, permission.key);
    if (normalized !== undefined) {
      assertApprovalRelations(
        [{ permission, approval: normalized }],
        policy.resources,
      );
    }
  } catch {
    return { problem: "invalid" };
  }
  if (normalized === undefined) {
    return { problem: "invalid" };
  }
  if (
    normalized !== "human" &&
    normalized.staleOn !== undefined &&
    (permission.kind !== "instance" ||
      policy.resources.get(permission.resource)?.version === undefined)
  ) {
    return { problem: "stale-on-without-version" };
  }
  return {
    entry: compact<LoadedApprovalPolicy>({
      name,
      permission: permission.key,
      classes,
      risk,
      effects,
      tags,
      tenant,
      actors: actors === undefined ? undefined : new Set(actors),
      principals,
      untrusted: raw["untrusted"] === true ? true : undefined,
      where: where === undefined ? undefined : normalizeWhere(where),
      check: check === undefined ? undefined : normalizeWhere(check),
      approval: normalized,
    }),
  };
}

/**
 * Checks one entry against the policy the way `approvalPoliciesFor` loads it,
 * for an application to refuse a bad entry when it is saved instead of finding
 * every call denied. Never throws.
 */
export function validateApprovalPolicy(
  policy: Policy,
  entry: unknown,
): ApprovalPolicyValidation {
  try {
    const checked = checkOne(policy, entry);
    return "problem" in checked
      ? { ok: false, problem: checked.problem }
      : { ok: true };
  } catch {
    return { ok: false, problem: "invalid" };
  }
}

/**
 * One raw entry checked against the policy: `null` when it names no permission
 * the policy declares (it applies to nothing), `undefined` when it does not
 * load.
 */
function loadOne(
  policy: Policy,
  raw: unknown,
): LoadedApprovalPolicy | null | undefined {
  const checked = checkOne(policy, raw);
  if ("entry" in checked) {
    return checked.entry;
  }
  return checked.problem === "unknown-permission" ? null : undefined;
}

function loadAll(policy: Policy, raw: unknown): LoadedApprovalPolicies {
  if (!Array.isArray(raw)) {
    return "failed";
  }
  const out: LoadedApprovalPolicy[] = [];
  for (const item of raw) {
    const loaded = loadOne(policy, item);
    if (loaded === undefined) {
      return "failed";
    }
    if (loaded !== null) {
      out.push(loaded);
    }
  }
  return Object.freeze({
    tighten: (code: Grant["approval"], input: TightenInput) =>
      tightenApproval(code, out, input),
    tightenDetailed: (code: Grant["approval"], input: TightenInput) =>
      tightenApprovalDetailed(code, out, input),
  });
}

/**
 * Validates and loads code-defined `approvalPolicies` passed to `definePolicy`.
 * Throws on any invalid entry or duplicate policy name.
 */
export function loadCodeApprovalPolicies(
  policy: Pick<Policy, "permissions" | "resources">,
  raw: readonly ApprovalPolicy[] | undefined,
): readonly LoadedApprovalPolicy[] | undefined {
  if (raw === undefined || raw.length === 0) {
    return undefined;
  }
  const seenNames = new Set<string>();
  const out: LoadedApprovalPolicy[] = [];
  for (const [index, item] of raw.entries()) {
    // SAFETY: checkOne reads only permissions and resources from policy.
    const checked = checkOne(policy as Policy, item);
    if ("problem" in checked) {
      throw new Error(
        `PermDock: approvalPolicies[${String(index)}] is invalid (${checked.problem})`,
      );
    }
    const { entry } = checked;
    if (entry.name !== undefined) {
      if (seenNames.has(entry.name)) {
        throw new Error(
          `PermDock: approvalPolicies declares duplicate name '${entry.name}'`,
        );
      }
      seenNames.add(entry.name);
    }
    out.push({ ...entry, fromCode: true });
  }
  return Object.freeze(out);
}

/**
 * Reads the source once for `tenants`; a throw or an invalid entry loads as
 * `"failed"`.
 */
export function approvalPoliciesFor(
  policy: Policy,
  source: ApprovalPolicySource,
  tenants: readonly string[],
  auth: AuthEvent[],
): LoadedApprovalPolicies | Promise<LoadedApprovalPolicies> {
  const threw = (): "failed" => {
    auth.push({ reason: "source-threw", source: "approvalPolicies" });
    return "failed";
  };
  let raw: unknown;
  try {
    raw = source.approvalPoliciesFor({ tenants });
  } catch {
    return threw();
  }
  if (isThenable(raw)) {
    return Promise.resolve(raw).then((value) => loadAll(policy, value), threw);
  }
  return loadAll(policy, raw);
}

/** An entry with `untrusted` matches only a call flagged untrusted. */
function untrustedMatches(
  entry: LoadedApprovalPolicy,
  untrusted: boolean | undefined,
): boolean {
  return entry.untrusted === undefined || untrusted === true;
}

function operationMetaMatches(
  entry: LoadedApprovalPolicy,
  operation: OperationMeta | undefined,
): boolean {
  if (operation === undefined) {
    return false;
  }
  const { tags } = entry;
  if (
    tags !== undefined &&
    !(operation.tags ?? []).some((tag) => tags.has(tag))
  ) {
    return false;
  }
  if (
    entry.risk !== undefined &&
    (operation.risk === undefined || !entry.risk.has(operation.risk))
  ) {
    return false;
  }
  const effects = entry.effects;
  return (
    effects === undefined ||
    (operation.effects ?? []).some((effect) => effects.has(effect))
  );
}

function metaMatches(
  entry: LoadedApprovalPolicy,
  operation: OperationMeta | undefined,
  permissionClass: string | undefined,
): boolean {
  const hasOpMeta =
    entry.risk !== undefined ||
    entry.effects !== undefined ||
    entry.tags !== undefined;
  const hasClasses = entry.classes !== undefined;
  if (!hasOpMeta && !hasClasses) {
    return true;
  }
  const classHit =
    hasClasses &&
    permissionClass !== undefined &&
    entry.classes.has(permissionClass);
  const opHit = hasOpMeta && operationMetaMatches(entry, operation);
  return classHit || opHit;
}

function callerMatches(entry: LoadedApprovalPolicy, subject: Subject): boolean {
  const hasActors = entry.actors !== undefined;
  const hasPrincipals = entry.principals !== undefined;
  if (!hasActors && !hasPrincipals) {
    return true;
  }
  const actorHit =
    hasActors &&
    subject.actor !== undefined &&
    entry.actors.has(subject.actor.kind);
  const principalHit =
    hasPrincipals &&
    subject.principal?.kind !== undefined &&
    entry.principals.has(subject.principal.kind);
  return actorHit || principalHit;
}

function matches(
  entry: LoadedApprovalPolicy,
  tenant: string | undefined,
  subject: Subject,
  current: unknown,
  next: unknown,
  now: number,
  scopes: readonly Scope[],
): boolean {
  if (entry.tenant !== undefined && entry.tenant !== tenant) {
    return false;
  }
  if (!callerMatches(entry, subject)) {
    return false;
  }
  if (
    entry.where !== undefined &&
    !evaluateCondition(entry.where, current, subject, now, scopes)
  ) {
    return false;
  }
  return (
    entry.check === undefined ||
    evaluateCondition(entry.check, next ?? current, subject, now, scopes)
  );
}

function asStages(
  approval: NonNullable<Grant["approval"]>,
): readonly ApprovalStage[] {
  if (approval === "human") {
    return [{ by: authenticated() }];
  }
  if (approval.stages !== undefined) {
    return approval.stages;
  }
  return [
    compact<ApprovalStage>({
      by: approval.by ?? authenticated(),
      quorum: approval.quorum,
    }),
  ];
}

/**
 * An entry's stages, each carrying the entry's escalation unless it has its
 * own.
 */
function entryStages(
  approval: NonNullable<Grant["approval"]>,
): readonly ApprovalStage[] {
  const stages = asStages(approval);
  if (approval === "human" || approval.escalation === undefined) {
    return stages;
  }
  const escalation = approval.escalation;
  return stages.map((stage) =>
    stage.escalation === undefined
      ? compact<ApprovalStage>({
          by: stage.by,
          quorum: stage.quorum,
          escalation,
        })
      : stage,
  );
}

function shorter(
  a: number | undefined,
  b: number | undefined,
): number | undefined {
  if (a === undefined) {
    return b;
  }
  if (b === undefined) {
    return a;
  }
  return (durationOf(b) ?? Infinity) < (durationOf(a) ?? Infinity) ? b : a;
}

/**
 * `code` with every matching entry added as further stages: the result needs
 * all of them (`'sequential'` when any part is ordered), keeps the code's
 * escalation, the shortest `ttl`, and `'authorize'` unless every part is
 * `'confirm'`. Without a matching entry, `code` unchanged.
 */
export function tightenApproval(
  code: Grant["approval"],
  entries: readonly LoadedApprovalPolicy[],
  input: {
    readonly permission: string;
    readonly permissionClass?: string | undefined;
    readonly exempt?: readonly string[] | undefined;
    readonly tenant: string | undefined;
    readonly subject: Subject;
    readonly current: unknown;
    readonly next: unknown;
    readonly now: number;
    readonly scopes: readonly Scope[];
    /** The meta of the operation the call decides, when it names one. */
    readonly operation?: OperationMeta | undefined;
    /** `DecideOptions.untrusted` of the call. */
    readonly untrusted?: boolean | undefined;
  },
): Grant["approval"] {
  return tightenApprovalDetailed(code, entries, input).approval;
}

export function tightenApprovalDetailed(
  code: Grant["approval"],
  entries: readonly LoadedApprovalPolicy[],
  input: {
    readonly permission: string;
    readonly permissionClass?: string | undefined;
    readonly exempt?: readonly string[] | undefined;
    readonly tenant: string | undefined;
    readonly subject: Subject;
    readonly current: unknown;
    readonly next: unknown;
    readonly now: number;
    readonly scopes: readonly Scope[];
    /** The meta of the operation the call decides, when it names one. */
    readonly operation?: OperationMeta | undefined;
    /** `DecideOptions.untrusted` of the call. */
    readonly untrusted?: boolean | undefined;
  },
): TightenResult {
  const extra = entries.filter(
    (entry) =>
      !(
        entry.fromCode === true &&
        entry.name !== undefined &&
        input.exempt?.includes(entry.name) === true
      ) &&
      (entry.permission === undefined ||
        entry.permission === input.permission) &&
      metaMatches(entry, input.operation, input.permissionClass) &&
      untrustedMatches(entry, input.untrusted) &&
      matches(
        entry,
        input.tenant,
        input.subject,
        input.current,
        input.next,
        input.now,
        input.scopes,
      ),
  );
  if (extra.length === 0) {
    return { approval: code, matched: [] };
  }
  const matched = extra
    .map((entry) => entry.name)
    .filter((name): name is string => name !== undefined);
  const parts = [
    ...(code === undefined ? [] : [code]),
    ...extra.map((entry) => entry.approval),
  ];
  const stages: ApprovalStage[] = [];
  const seen = new Set<string>();
  let sequential = false;
  let authorize = false;
  let fallback = true;
  let staleOn: ApprovalRequirement["staleOn"];
  let ttl: number | undefined;
  for (const [index, part] of parts.entries()) {
    const fromCode = code !== undefined && index === 0;
    for (const stage of fromCode ? asStages(part) : entryStages(part)) {
      const key = JSON.stringify(stage);
      if (!seen.has(key)) {
        seen.add(key);
        stages.push(stage);
      }
    }
    if (part === "human") {
      authorize = true;
      fallback = false;
      continue;
    }
    sequential ||= part.combine === "sequential";
    if (part.mode !== "confirm") {
      authorize = true;
      fallback &&= part.fallback === "confirm";
    }
    staleOn ??= part.staleOn;
    ttl = shorter(ttl, part.ttl);
  }
  return {
    approval: compact<ApprovalRequirement>({
      combine: sequential ? "sequential" : "all",
      stages,
      mode: authorize ? undefined : "confirm",
      fallback: authorize && fallback ? "confirm" : undefined,
      staleOn,
      ttl,
      escalation:
        code === undefined || code === "human" ? undefined : code.escalation,
    }),
    matched,
  };
}
