import type { AuthEvent } from "../event-types.ts";
import type { Scope } from "../scopes.ts";
import type { Membership } from "../subject.ts";
import type { ResourceRoleWalk } from "../tenancy.ts";
import type { EvaluationCall, HeldRoles, Rows } from "./state.ts";

import { isSupportMembership } from "../elevated.ts";
import { emitSafe } from "../events.ts";
import { resourceRoleCondition } from "../grantee-conditions.ts";
import { idText } from "../ids.ts";
import { resolveRelated } from "../relation-walk.ts";
import { expandRoleNames } from "../role-loading.ts";
import { isRowPair } from "../row-pair.ts";
import { customRoleOwnerOf, tenantOf } from "../scopes.ts";
import { inWithin, isMembershipExpired } from "../tenancy.ts";
import { PermDockValidationError } from "../validation-error.ts";
import { validateBoundary } from "../validation.ts";

/**
 * The rows after boundary validation; on `invalid`, the rows validated before
 * the failure.
 */
export function validatedRows(
  call: EvaluationCall,
  data: unknown,
  rows: Rows,
): Rows & { readonly invalid?: PermDockValidationError } {
  const { permission, policy, options } = call;
  if (
    data === undefined &&
    !(permission.kind === "instance" && policy.validate === "always")
  ) {
    return rows;
  }
  const check = (value: unknown): unknown =>
    validateBoundary(
      permission,
      call.resource,
      value,
      policy.validate,
      options.trusted === true,
      options.boundary ?? "manual",
    );
  let current = rows.current;
  try {
    if (permission.kind === "instance" && isRowPair(data)) {
      current = check(data.current);
      return { current, next: check(data.next) };
    }
    const validated = check(data);
    return permission.kind === "instance"
      ? { current: validated, next: validated }
      : { current, next: validated };
  } catch (error) {
    if (
      error instanceof PermDockValidationError &&
      error.code === "invalid-data"
    ) {
      return { current, next: rows.next, invalid: error };
    }
    throw error;
  }
}

export function heldRoles(
  call: EvaluationCall,
  scopes: readonly Scope[],
  declared: ReadonlySet<string>,
): HeldRoles {
  const { subject, env } = call;
  const global = expandRoleNames(
    subject.principal?.roles ?? [],
    declared,
    env.customRoles,
    subject.principal?.tenant,
    env.customLookup,
  );
  if (subject.principal !== null && global.unknown.length > 0) {
    // SAFETY: emitSafe passes these listeners only the AuthEvent literal below.
    emitSafe(
      env.listeners.auth as unknown as Set<(payload: unknown) => void>,
      { reason: "unknown-role", source: "roles" } satisfies AuthEvent,
      env.listeners,
    );
  }
  const slot = env.held?.subject === subject ? env.held : undefined;
  const known = slot?.roles;
  if (known !== undefined) {
    return {
      global: known.global,
      matching: known.matching,
      tenantCandidates: known.tenantCandidates,
      byOwner: known.byOwner,
      denials: known.denials.map((denial) => ({ ...denial })),
    };
  }
  const matching = new Set<string>(global.roles);
  const denials: HeldRoles["denials"] = [];
  const memberships = subject.principal?.memberships ?? [];
  const tenant = subject.principal?.tenant;
  const tenantCandidates: Membership[] | undefined =
    tenant === undefined || memberships.length < 2 ? undefined : [];
  const byOwner =
    env.customGrants.length > 0 && memberships.length > 1
      ? new Map<string, Membership[]>()
      : undefined;
  for (const membership of memberships) {
    // Expiry contributes a denial even outside the selected tenant or team.
    // Its clock is the decision's, not the instance's.
    if (
      tenantCandidates !== undefined &&
      (membership.expiresAt !== undefined ||
        tenantOf(membership, scopes) === tenant)
    ) {
      tenantCandidates.push(membership);
    }
    if (!inWithin(membership, scopes, env.within)) {
      continue;
    }
    const owner = customRoleOwnerOf(membership, scopes);
    if (byOwner !== undefined) {
      const key = idText(owner);
      if (key !== undefined) {
        const group = byOwner.get(key);
        if (group === undefined) {
          byOwner.set(key, [membership]);
        } else {
          group.push(membership);
        }
      }
    }
    const expanded = expandRoleNames(
      membership.roles,
      declared,
      env.customRoles,
      owner,
      env.customLookup,
    );
    for (const name of expanded.roles) {
      matching.add(name);
    }
    for (const name of expanded.unknown) {
      denials.push({ role: name, reason: "unknown-role" });
    }
  }
  if (slot !== undefined) {
    slot.roles = {
      global,
      matching,
      tenantCandidates,
      byOwner,
      denials: denials.map((denial) => ({ ...denial })),
    };
  }
  return { global, matching, tenantCandidates, byOwner, denials };
}

/** A support membership the policy says needs an actor, held without one. */
export function lacksActor(
  call: EvaluationCall,
  scopes: readonly Scope[],
): boolean {
  const { subject, now, env } = call;
  const { actorVias } = call.policy.index;
  return (
    actorVias.size > 0 &&
    subject.actor === undefined &&
    (subject.principal?.memberships ?? []).some(
      (membership) =>
        isSupportMembership(membership, actorVias) &&
        !isMembershipExpired(membership, now) &&
        inWithin(membership, scopes, env.within),
    )
  );
}

export function walkRoleFor(
  call: EvaluationCall,
): ResourceRoleWalk | undefined {
  const { env } = call;
  if (env.relations?.available !== true) {
    return undefined;
  }
  return (membership, row) => {
    const on = membership.on;
    const condition =
      on === undefined
        ? undefined
        : resourceRoleCondition(
            call.resource,
            on.resource,
            [on.id],
            call.policy.resources,
          );
    return condition === undefined || env.relations === undefined
      ? false
      : resolveRelated(condition, row, call.subject, call.now, env.relations);
  };
}
