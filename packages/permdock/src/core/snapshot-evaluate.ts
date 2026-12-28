import type {
  Decision,
  Denial,
  DenialReason,
  MatchedGrant,
  TraceSkip,
  TraceSkipReason,
} from "./decision.ts";
import type { DecideOptions, WhereResult } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Scope } from "./scopes.ts";
import type { ExpandedSnapshot, SnapshotGrant } from "./snapshot-types.ts";
import type { Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";

import { evaluateCondition } from "../conditions/condition-evaluate.ts";
import { requiresApproval } from "./approval-required.ts";
import { compact } from "./compact.ts";
import {
  coveredByDelegation,
  interactiveOnlyRefuses,
  readOnlyActorRefuses,
} from "./delegation.ts";
import { grantCoversField } from "./fields.ts";
import { freezeDeep } from "./freeze.ts";
import { matchGrantee } from "./grantee-match.ts";
import { resourceIdOf } from "./resource-ref.ts";
import { rowIdOf, rowValues, selfRow } from "./row-pair.ts";
import { scopeList } from "./scopes.ts";
import { grantsOf } from "./snapshot-index.ts";
import {
  activeFor,
  inWithin,
  isMembershipExpired,
  missingMembership,
  nestedAppliesWithoutRow,
  nowSeconds,
  rowInScope,
  suspensionFirst,
} from "./tenancy.ts";
import { epochSeconds, INVALID_NOW } from "./time.ts";
import { decisionToken, tokenPayload } from "./token.ts";
import { isActive, readWireValidity } from "./validity.ts";
import { whereFromGrants } from "./where-scope.ts";

function coveredByInclude(
  snapshot: ExpandedSnapshot,
  permission: Permission,
): boolean {
  const include = snapshot.include;
  if (include === undefined || include.length === 0) {
    return true;
  }
  return include.some(
    (prefix) =>
      permission.key === prefix ||
      permission.key.startsWith(`${prefix}.`) ||
      permission.resource === prefix,
  );
}

/**
 * The field of `resource` that holds scope `name`'s id in a snapshot: its
 * `fields` entry, else the scope's key.
 */
function snapshotField(
  snapshot: ExpandedSnapshot,
  name: string,
  resource: string,
): string | undefined {
  const entry = snapshot.scopes?.find((item) => item.name === name);
  const field = entry?.fields?.[resource];
  return field ?? entry?.key;
}

/**
 * The row of a check with no row on a resource the snapshot lists in `self`, as
 * the server builds it; `undefined` for every other check.
 */
function selfRowOf(
  snapshot: ExpandedSnapshot,
  subject: Subject,
  permission: Permission,
  data: unknown,
): Readonly<Record<string, string>> | undefined {
  if (
    data !== undefined ||
    permission.kind !== "instance" ||
    !Array.isArray(snapshot.self) ||
    !snapshot.self.includes(permission.resource)
  ) {
    return undefined;
  }
  const root = snapshot.scopes?.[0];
  return selfRow(
    subject.principal,
    snapshot.ids?.[permission.resource] ?? "id",
    root?.resources?.includes(permission.resource) === true
      ? snapshotField(snapshot, root.name, permission.resource)
      : undefined,
  );
}

function scopeOk(
  snapshot: ExpandedSnapshot,
  grant: SnapshotGrant,
  permission: Permission,
  subject: Subject,
  data: unknown,
  within: Within | undefined,
  now: number,
  only: string | undefined,
):
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: DenialReason } {
  const scope = grant.scope;
  if (scope === undefined) {
    return { ok: true };
  }
  if (only !== undefined && scope !== only) {
    return { ok: false, reason: "scope" };
  }
  const principal = subject.principal;
  const membership = grant.membership;
  if (principal === null) {
    return { ok: false, reason: "no-membership" };
  }
  if (membership === undefined) {
    return { ok: false, reason: missingMembership(principal) };
  }
  if (isMembershipExpired(membership, now)) {
    return { ok: false, reason: "expired-membership" };
  }
  if (typeof scope === "string") {
    const scopes = scopeList(snapshot.scopes);
    // A scope the snapshot does not list has no row keys to check: fail closed.
    if (
      membership.scope !== scope ||
      !scopes.some((entry) => entry.name === scope)
    ) {
      return { ok: false, reason: "scope" };
    }
    if (!activeFor(membership, scopes, principal.tenant)) {
      return {
        ok: false,
        reason:
          principal.tenant === undefined && principal.unheldTenant === undefined
            ? "no-tenant"
            : principal.tenant === undefined
              ? missingMembership(principal)
              : "tenant-mismatch",
      };
    }
    if (!inWithin(membership, scopes, within)) {
      return { ok: false, reason: "scope" };
    }
    if (data === null || typeof data !== "object") {
      return permission.kind !== "instance" ||
        nestedAppliesWithoutRow(membership, scopes, data, within)
        ? { ok: true }
        : { ok: false, reason: "scope" };
    }
    const partitioned = (name: string): boolean =>
      snapshot.scopes
        ?.find((entry) => entry.name === name)
        ?.resources?.includes(permission.resource) === true;
    return rowInScope(membership, scopes, data, partitioned, (name) =>
      snapshotField(snapshot, name, permission.resource),
    );
  }
  const on = membership.on;
  // A snapshot carries no parent graph: only a row of the membership's own
  // resource matches, by id; a descendant row fails closed.
  if (
    on === undefined ||
    on.resource !== scope.resource ||
    on.resource !== permission.resource
  ) {
    return { ok: false, reason: "scope" };
  }
  if (on.id !== rowIdOf(data, snapshot.ids?.[permission.resource])) {
    return { ok: false, reason: "scope" };
  }
  return { ok: true };
}

function conditionOk(
  grant: SnapshotGrant,
  permission: Permission,
  current: unknown,
  next: unknown,
  subject: Subject,
  now: number,
  scopes: readonly Scope[],
): { readonly matched: boolean; readonly reason?: DenialReason } {
  let opaqueReached = false;
  const onOpaque = (): void => {
    opaqueReached = true;
  };
  if (grant.portable === false) {
    return { matched: false, reason: "opaque-condition" };
  }
  // As in process: an allow needs `where` on the current row and `check` (or
  // an update's `where`) on the next; a deny applies when either matches.
  const deny = grant.effect === "deny";
  let whereMatched: boolean | undefined;
  if (grant.where !== undefined) {
    if (permission.kind === "collection" || current === undefined) {
      return { matched: false, reason: "condition" };
    }
    if (grant.where.op === "opaque" || grant.check?.op === "opaque") {
      return { matched: false, reason: "opaque-condition" };
    }
    whereMatched = evaluateCondition(
      grant.where,
      current,
      subject,
      now,
      scopes,
      undefined,
      onOpaque,
    );
    if (opaqueReached) {
      return { matched: false, reason: "opaque-condition" };
    }
    if (whereMatched && deny) {
      return { matched: true };
    }
    if (!whereMatched && !deny) {
      return { matched: false, reason: "condition" };
    }
  }
  const check =
    grant.check ?? (permission.action === "update" ? grant.where : undefined);
  if (check === undefined && whereMatched === false) {
    return { matched: false, reason: "condition" };
  }
  if (check !== undefined) {
    if (check.op === "opaque") {
      return { matched: false, reason: "opaque-condition" };
    }
    if (next === undefined) {
      return { matched: false, reason: "condition" };
    }
    const matched = evaluateCondition(
      check,
      next,
      subject,
      now,
      scopes,
      undefined,
      onOpaque,
    );
    if (opaqueReached) {
      return { matched: false, reason: "opaque-condition" };
    }
    if (!matched) {
      return { matched: false, reason: "condition" };
    }
  }
  return { matched: true };
}

type SnapshotTracer = {
  evaluated: number;
  readonly allows: MatchedGrant[];
  readonly denies: MatchedGrant[];
  readonly skipped: TraceSkip[];
};

function matchedOf(grant: SnapshotGrant): MatchedGrant {
  return compact<MatchedGrant>({
    role: grant.role,
    permission: grant.permission,
    name: grant.name,
    meta: grant.meta,
    to: grant.to,
    where: grant.where,
    check: grant.check,
    approval: grant.approval,
  });
}

export function evaluateSnapshot(
  snapshot: ExpandedSnapshot,
  subject: Subject,
  permission: Permission,
  data: unknown,
  within: Within | undefined,
  options: DecideOptions,
  // `can()` reads only the outcome: the decision is neither frozen nor given a token.
  outcomeOnly = false,
  // Listings can exclude other tenants' grants before evaluating a key.
  candidates?: readonly SnapshotGrant[],
): Decision {
  let clock = options.now === undefined ? undefined : epochSeconds(options.now);
  const now = (): number => (clock ??= nowSeconds());
  const tracer: SnapshotTracer | undefined =
    options.explain === true
      ? { evaluated: 0, allows: [], denies: [], skipped: [] }
      : undefined;
  const done = (raw: Decision): Decision => {
    if (outcomeOnly) {
      return raw;
    }
    const decision: Decision =
      raw.outcome === "denied" ? { ...raw, permission: permission.key } : raw;
    return freezeDeep(
      tracer === undefined
        ? decision
        : {
            ...decision,
            trace: {
              evaluated: tracer.evaluated,
              allows: tracer.allows,
              denies: tracer.denies,
              skipped: tracer.skipped,
            },
          },
    );
  };
  const skip = (grant: SnapshotGrant, why: TraceSkipReason): void => {
    tracer?.skipped.push({
      role: grant.role,
      permission: grant.permission,
      effect: grant.effect,
      why,
    });
  };
  const tenant = subject.principal?.tenant;
  if (
    !coveredByInclude(snapshot, permission) ||
    (tenant !== undefined && snapshot.truncated?.includes(tenant) === true)
  ) {
    return done({
      outcome: "denied",
      denials: [{ role: null, reason: "opaque-condition" }],
      alternatives: [],
    });
  }
  if (clock !== undefined && !Number.isFinite(clock)) {
    return done({
      outcome: "denied",
      denials: [{ role: null, reason: "validation", detail: INVALID_NOW }],
      alternatives: [],
    });
  }
  const scopes = scopeList(snapshot.scopes);
  const own = selfRowOf(snapshot, subject, permission, data);
  const { current, next } =
    own === undefined
      ? rowValues(permission, data)
      : { current: own, next: own };
  const denials: Denial[] = [];
  const allows: SnapshotGrant[] = [];
  for (const grant of candidates ?? grantsOf(snapshot, permission.key)) {
    if (tracer !== undefined) {
      tracer.evaluated += 1;
    }
    const match = matchGrantee(
      grant.to,
      subject,
      now(),
      undefined,
      scopes,
      undefined,
      grant.effect === "deny",
    );
    if (!match.matched) {
      denials.push(
        compact({
          role: grant.role,
          reason: match.reason ?? "no-grant",
          to: grant.to,
        }),
      );
      continue;
    }
    let scoped = scopeOk(
      snapshot,
      grant,
      permission,
      subject,
      permission.kind === "instance" ? current : next,
      within,
      now(),
      options.scope,
    );
    // An allow needs both rows of an update pair in scope; a deny either.
    if (
      scoped.ok !== (grant.effect === "deny") &&
      permission.kind === "instance" &&
      next !== current
    ) {
      scoped = scopeOk(
        snapshot,
        grant,
        permission,
        subject,
        next,
        within,
        now(),
        options.scope,
      );
    }
    if (!scoped.ok) {
      denials.push(
        compact({ role: grant.role, reason: scoped.reason, to: grant.to }),
      );
      continue;
    }
    if (!isActive(readWireValidity(grant.validity, grant.effect), now())) {
      if (grant.effect === "allow") {
        denials.push({
          role: grant.role,
          reason: "inactive-grant",
          detail: grant.validity,
        });
      } else {
        skip(grant, "validity");
      }
      continue;
    }
    if (grant.effect === "deny" && grant.portable === false) {
      if (!grantCoversField(grant.fields, options.field, grant.effect)) {
        skip(grant, "field");
        continue;
      }
      tracer?.denies.push(matchedOf(grant));
      return done({
        outcome: "denied",
        denials: [{ role: grant.role, reason: "opaque-condition" }],
        alternatives: [],
      });
    }
    const condition = conditionOk(
      grant,
      permission,
      current,
      next,
      subject,
      now(),
      scopes,
    );
    if (
      !condition.matched &&
      grant.effect === "deny" &&
      condition.reason === "opaque-condition" &&
      grantCoversField(grant.fields, options.field, grant.effect)
    ) {
      tracer?.denies.push(matchedOf(grant));
      return done({
        outcome: "denied",
        denials: [{ role: grant.role, reason: "opaque-condition" }],
        alternatives: [],
      });
    }
    if (!condition.matched) {
      denials.push({
        role: grant.role,
        reason: condition.reason ?? "condition",
      });
      continue;
    }
    if (!grantCoversField(grant.fields, options.field, grant.effect)) {
      skip(grant, "field");
      continue;
    }
    if (grant.effect === "deny") {
      tracer?.denies.push(matchedOf(grant));
      return done({
        outcome: "denied",
        denials: [{ role: grant.role, reason: "deny" }],
        alternatives: [],
      });
    }
    tracer?.allows.push(matchedOf(grant));
    allows.push(grant);
  }
  // Allows OR together: one that grants outright wins over one that asks for
  // approval, whatever their order, as on the server.
  const matched =
    allows.find((allow) => !requiresApproval(allow.approval)) ?? allows[0];
  if (matched === undefined) {
    for (const entry of snapshot.notEntitled ?? []) {
      if (entry.permission === permission.key) {
        denials.push({
          role: entry.role,
          reason: "not-entitled",
          to: entry.to,
        });
      }
    }
    const listed = suspensionFirst(subject.principal, denials);
    return done({
      outcome: "denied",
      denials:
        listed.length > 0
          ? listed
          : [
              {
                role: null,
                reason: subject.principal === null ? "anonymous" : "no-grant",
              },
            ],
      alternatives: [],
    });
  }
  if (
    (snapshot.delegated !== undefined &&
      !snapshot.delegated.includes(permission.key)) ||
    readOnlyActorRefuses(subject.actor, permission) ||
    interactiveOnlyRefuses(subject, permission)
  ) {
    return done({
      outcome: "denied",
      denials: [{ role: null, reason: "not-delegated" }],
      alternatives: [],
    });
  }
  const miss = coveredByDelegation(
    permission,
    subject.delegation,
    resourceIdOf(current),
    subject.actor !== undefined && snapshot.delegated === undefined,
  );
  if (miss !== undefined) {
    return done({
      outcome: "denied",
      denials: [{ role: null, reason: miss }],
      alternatives: [],
    });
  }
  const resourceId =
    permission.kind === "collection"
      ? "*"
      : rowIdOf(current, snapshot.ids?.[permission.resource]);
  // Rowless listings and `can()` discard the grant details and obligations.
  if (outcomeOnly && !requiresApproval(matched.approval)) {
    return {
      outcome: "granted",
      subject,
      matched: { role: matched.role, permission: matched.permission },
      token: "",
    };
  }
  const token = outcomeOnly
    ? ""
    : decisionToken({
        key: permission.key,
        resourceId,
        principal: subject.principal,
        actor: subject.actor,
        source: `snapshot:${snapshot.issuedAt}`,
        payload: tokenPayload(resourceId, next ?? current, options.args),
        fingerprint: options.fingerprint,
        operation: options.operation?.name,
      });
  const grant = matchedOf(matched);
  if (requiresApproval(matched.approval)) {
    return done(
      compact<Decision>({
        outcome: "approval-required",
        grant,
        reason: "human",
        token,
        fingerprint: options.fingerprint,
      }),
    );
  }
  return done(
    compact<Decision>({
      outcome: "granted",
      subject,
      matched: grant,
      token,
      obligations: matched.obligations,
    }),
  );
}

export function whereFromSnapshot(
  snapshot: ExpandedSnapshot,
  subject: Subject,
  permission: Permission,
  within?: Within,
): WhereResult {
  return whereFromGrants(grantsOf(snapshot, permission.key), {
    resource: permission.resource,
    scopes: scopeList(snapshot.scopes),
    partitioned: (name) =>
      snapshot.scopes
        ?.find((entry) => entry.name === name)
        ?.resources?.includes(permission.resource) === true,
    fieldOf: (name) => snapshotField(snapshot, name, permission.resource),
    tenant: subject.principal?.tenant,
    within,
    now: nowSeconds(),
    subject,
  });
}
