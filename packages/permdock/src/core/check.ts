import type { AccessOutcome } from "./access-outcome.ts";
import type { Decision } from "./decision.ts";
import type { DecideOptions, PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Policy, PolicySelfData } from "./policy-types.ts";
import type { Membership, Subject } from "./subject.ts";

import { accessOutcome } from "./access-outcome.ts";
import { boundedGet } from "./bounded-map.ts";
import { isGlobalPermission } from "./granted-permissions.ts";
import { listPermissions } from "./permission-registry.ts";
import { scopeList, tenantOf } from "./scopes.ts";
import { isMembershipExpired } from "./tenancy.ts";
import { epochSeconds } from "./time.ts";
import { unreadableDecision } from "./unreadable-decision.ts";

/** What `permdock.check()` decides with, beside the permission. */
export type CheckOptions<D = unknown> = Pick<
  DecideOptions,
  | "trusted"
  | "boundary"
  | "now"
  | "field"
  | "explain"
  | "scope"
  | "call"
  | "adapter"
  | "x"
> & {
  /**
   * The tenant to check in; default the active tenant. A permission only global
   * roles allow, and one the policy's `selfData` covers, is checked without a
   * tenant.
   */
  readonly tenant?: string | null;
  /**
   * The row to decide on; default the policy's `selfData` row for the
   * permission, then none.
   */
  readonly data?: D;
};

/** The answer of `permdock.check()`: the decision and how to answer it. */
export type AccessCheck = {
  /**
   * The decision as an `AccessOutcome`, with a tenant check classified by the
   * subject's membership there: `no-tenant` when a tenant permission is checked
   * with no tenant, `no-membership` when the subject is not a member of the
   * tenant, `denied` when a member lacks the grant.
   */
  readonly outcome: AccessOutcome;
  readonly decision: Decision;
};

/** What `permdock.grantedKeySets()` lists keys for. */
export type GrantedKeySetsOptions = {
  /** Default every tenant the subject is a member of (`permdock.tenants()`). */
  readonly tenants?: readonly string[];
  /** Only memberships of this declared scope count in each tenant. */
  readonly scope?: string;
};

/**
 * The permission keys `permdock.check()` grants without a row, per tenant and
 * without one, with each distinct list stored once: plain JSON for a client
 * that filters by permission without loading the policy. Read it with
 * `permdock/keys`.
 */
export type GrantedKeySets = {
  /** Distinct key lists, each ordered by key. */
  readonly sets: readonly (readonly string[])[];
  /** The index in `sets` of each tenant's keys. */
  readonly tenants: Readonly<Record<string, number>>;
  /**
   * The index in `sets` of the keys held without a tenant: the permissions only
   * global roles allow and those `selfData` covers.
   */
  readonly noTenant: number;
};

/**
 * The parts of an instance `check` reads: every `PermDock` shape has them, with
 * `R` the decision (`Promise<Decision>` on `permdock/pdp`).
 */
export type CheckTarget<R> = {
  readonly decide: (
    permission: Permission,
    data?: unknown,
    options?: DecideOptions,
  ) => R;
  readonly tenant: (id: string) => CheckTarget<R>;
  readonly memberships: () => readonly Membership[];
  readonly subject: Subject;
};

type Checked = CheckTarget<Decision>;

/** What `checkWith` knows about the policy, or nothing for a snapshot. */
export type CheckContext = {
  readonly policy: Policy | undefined;
  /** Tenant instances built so far, owned by the instance that checks. */
  readonly views: Map<string, unknown>;
  /** Policy classification only. Each listing must call `checkWith` again. */
  untenanted?: readonly Permission[];
};

/** A fresh context for one instance. */
export function checkContext(policy: Policy | undefined): CheckContext {
  return { policy, views: new Map() };
}

function isUntenanted(
  policy: Policy | undefined,
  permission: Permission,
): boolean {
  return (
    policy !== undefined &&
    (isGlobalPermission(policy, permission) ||
      selfDataFor(policy, permission) !== undefined)
  );
}

function selfDataFor(
  policy: Policy,
  permission: Permission,
): PolicySelfData | undefined {
  return policy.selfData?.find((entry) =>
    entry.permissions.includes(permission.key),
  );
}

function hasText(value: string | null | undefined): value is string {
  return value !== undefined && value !== null && value !== "";
}

/**
 * Whether the subject holds a live membership in `tenant` whose `via` the
 * policy's `memberVia` lists (any `via` without the option).
 */
function isMemberOf(
  context: CheckContext,
  permdock: CheckTarget<unknown>,
  tenant: string,
  now: number | undefined,
): boolean {
  const scopes = scopeList(context.policy?.scopes);
  const via = context.policy?.memberVia;
  return permdock
    .memberships()
    .some(
      (membership) =>
        !isMembershipExpired(membership, now) &&
        tenantOf(membership, scopes) === tenant &&
        (via === undefined ||
          (membership.via !== undefined && via.includes(membership.via))),
    );
}

function nowOf(options: CheckOptions | undefined): number | undefined {
  return options?.now === undefined ? undefined : epochSeconds(options.now);
}

type CheckPlan<R> = {
  readonly target: CheckTarget<R>;
  readonly data: unknown;
  readonly options: DecideOptions;
  readonly untenanted: boolean;
  readonly tenant: string | undefined;
};

/** Where and on what row `check` decides; throws when a `selfData` row throws. */
function planCheck<R>(
  context: CheckContext,
  permdock: CheckTarget<R>,
  permission: Permission,
  options: CheckOptions | undefined,
): CheckPlan<R> {
  const { tenant: requested, data: given, ...decideOptions } = options ?? {};
  const principal = permdock.subject.principal;
  const untenanted = isUntenanted(context.policy, permission);
  const self =
    context.policy === undefined
      ? undefined
      : selfDataFor(context.policy, permission);
  let data: unknown = given;
  let trusted = decideOptions.trusted;
  if (given === undefined && self !== undefined && principal !== null) {
    data = self.data(principal);
    // Built from the verified principal, never from the request.
    trusted = true;
  }
  const tenant = hasText(requested) ? requested : principal?.tenant;
  const local =
    untenanted || tenant === undefined || tenant === principal?.tenant;
  // SAFETY: each context belongs to one instance, so its views share that instance's shape.
  const view = (id: string): CheckTarget<R> =>
    boundedGet(context.views, id, () => permdock.tenant(id)) as CheckTarget<R>;
  const target = local ? permdock : view(tenant);
  return {
    target,
    data,
    options: {
      ...decideOptions,
      ...(trusted === undefined ? {} : { trusted }),
    },
    untenanted,
    tenant,
  };
}

function answer<R>(
  context: CheckContext,
  plan: CheckPlan<R>,
  decision: Decision,
  options: CheckOptions | undefined,
): AccessCheck {
  return {
    outcome: classify(context, plan.target, decision, {
      untenanted: plan.untenanted,
      tenant: plan.tenant,
      now: nowOf(options),
    }),
    decision,
  };
}

function unreadable(options: CheckOptions | undefined): AccessCheck {
  const decision = unreadableDecision(options?.explain === true);
  return { outcome: accessOutcome(decision), decision };
}

/**
 * `permdock.check(permission, options)`: decide once, in the tenant the call
 * names (or the active one), and classify the answer. Never throws: a
 * `selfData` row that throws, or an instance that cannot be built, denies.
 */
export function checkWith(
  context: CheckContext,
  permdock: Checked,
  permission: Permission,
  options?: CheckOptions,
): AccessCheck {
  try {
    const plan = planCheck(context, permdock, permission, options);
    const decision = plan.target.decide(permission, plan.data, plan.options);
    return answer(context, plan, decision, options);
  } catch {
    return unreadable(options);
  }
}

/** `checkWith` for an instance whose `decide` answers a promise. */
export async function checkAsyncWith(
  context: CheckContext,
  permdock: CheckTarget<Promise<Decision>>,
  permission: Permission,
  options?: CheckOptions,
): Promise<AccessCheck> {
  try {
    const plan = planCheck(context, permdock, permission, options);
    const decision = await plan.target.decide(
      permission,
      plan.data,
      plan.options,
    );
    return answer(context, plan, decision, options);
  } catch {
    return unreadable(options);
  }
}

function classify(
  context: CheckContext,
  target: CheckTarget<unknown>,
  decision: Decision,
  facts: {
    readonly untenanted: boolean;
    readonly tenant: string | undefined;
    readonly now: number | undefined;
  },
): AccessOutcome {
  const outcome = accessOutcome(decision);
  switch (outcome) {
    case "granted":
    case "approval-required":
    case "anonymous":
    case "suspended":
      return outcome;
    case "no-tenant":
    case "no-membership":
    case "denied": {
      if (facts.untenanted || context.policy === undefined) {
        return outcome;
      }
      if (facts.tenant === undefined) {
        return "no-tenant";
      }
      return isMemberOf(context, target, facts.tenant, facts.now)
        ? "denied"
        : "no-membership";
    }
    default: {
      const never: never = outcome;
      return never;
    }
  }
}

/** A separator no permission key holds. */
const KEY_SEPARATOR = "\u0000";

/**
 * `permdock.grantedKeySets(options)`: the keys `check` grants without a row in
 * each tenant, deduplicated. The untenanted keys are checked once and added to
 * every tenant; the tenant keys come from `grantedPermissions`.
 */
export function grantedKeySetsWith(
  context: CheckContext,
  permdock: Pick<PermDock, "grantedPermissions" | "tenants"> & Checked,
  options: GrantedKeySetsOptions = {},
): GrantedKeySets {
  const policy = context.policy;
  const everywhere: string[] = [];
  if (policy !== undefined) {
    context.untenanted ??= listPermissions(policy.permissions).filter(
      (permission) => isUntenanted(policy, permission),
    );
    for (const permission of context.untenanted) {
      if (checkWith(context, permdock, permission).outcome === "granted") {
        everywhere.push(permission.key);
      }
    }
  }
  const sets: (readonly string[])[] = [];
  const indexOf = new Map<string, number>();
  const store = (keys: Iterable<string>): number => {
    const sorted = [...new Set(keys)].toSorted();
    const signature = sorted.join(KEY_SEPARATOR);
    let index = indexOf.get(signature);
    if (index === undefined) {
      index = sets.length;
      sets.push(Object.freeze(sorted));
      indexOf.set(signature, index);
    }
    return index;
  };
  const noTenant = store(everywhere);
  const byTenant = new Map<string, number>();
  const tenants =
    policy === undefined ? [] : (options.tenants ?? permdock.tenants());
  for (const tenant of tenants) {
    if (byTenant.has(tenant) || tenant === "") {
      continue;
    }
    const keys = [...everywhere];
    for (const permission of permdock.grantedPermissions({
      tenant,
      ...(options.scope === undefined ? {} : { scope: options.scope }),
    })) {
      keys.push(permission.key);
    }
    byTenant.set(tenant, store(keys));
  }
  // fromEntries defines own properties, so a tenant named `__proto__` is a key like any other.
  return Object.freeze({
    sets: Object.freeze(sets),
    tenants: Object.freeze(Object.fromEntries(byTenant)),
    noTenant,
  });
}
