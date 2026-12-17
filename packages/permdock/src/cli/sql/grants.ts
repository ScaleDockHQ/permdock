import type { AssuranceGrantee, PlanGrantee } from "../../core/grantee.ts";
import type { Condition, Grant, Grantee, Policy } from "../../index.ts";

import {
  inheritCondition,
  relationCondition,
} from "../../core/grantee-conditions.ts";
import { scopeList } from "../../core/scopes.ts";
import { listRoles } from "../../index.ts";
import { configError } from "../core/errors.ts";
import { andConditions } from "./conditions.ts";

/** Who a grant reaches before any row condition applies. */
export type RlsAccess =
  | { readonly kind: "anyone" }
  | { readonly kind: "authenticated" }
  | {
      readonly kind: "role";
      readonly role: string;
      /** `'global'` or a scope name. */
      readonly scope: string;
    }
  | {
      readonly kind: "resource";
      readonly role: string;
      readonly resource: string;
    }
  /**
   * A `deny` for delegated `oauth-client` actors: a token with `client_id` or
   * `act`.
   */
  | { readonly kind: "actor"; readonly actor: "oauth-client" };

/**
 * The `role_permissions` grant key of a break-glass grant. It differs from the
 * permission key, so `authorize()` and the table policies never count it; only
 * the break-glass read asks for it.
 */
export function breakGlassKey(permission: string): string {
  return `${permission}#break-glass`;
}

/**
 * The `role_permissions` grant key of an approval grant. It differs from the
 * permission key, so `authorize()`, `permitted_<scope>_permission_keys` and
 * plain table policies never count it as granted.
 */
export function approvalGrantKey(permission: string, index = 0): string {
  return index === 0
    ? `${permission}#approval`
    : `${permission}#approval#${String(index + 1)}`;
}

export function isApprovalGrantKey(grantKey: string): boolean {
  return grantKey.endsWith("#approval") || /#approval#\d+$/u.test(grantKey);
}

/**
 * The role and scope holding a break-glass grant. `breakGlass()` sets `to:
 * authenticated`, so inside `role()` the role is on the grant itself.
 */
export function breakGlassHolder(
  item: RlsGrant,
): { readonly role: string; readonly scope: string } | undefined {
  if (item.access.kind === "role") {
    return { role: item.access.role, scope: item.access.scope };
  }
  const { role, scope } = item.grant;
  return role === null || typeof scope !== "string"
    ? undefined
    : { role, scope };
}

export type RlsGrant = {
  readonly grant: Grant;
  /** Role name, or `anyone` / `authenticated`, for policy names and messages. */
  readonly label: string;
  readonly access: RlsAccess;
  /** `grant.where` and any relation grantee's row condition, ANDed. */
  readonly where?: Condition;
  /**
   * `assurance()` grantees the subject must meet as well, ANDed. Set only when
   * `collectGrants` is called with `{ assurance: true }`.
   */
  readonly assurance?: readonly AssuranceGrantee[];
  /**
   * `plan()` grantees the row's tenant must hold as well, ANDed. Set only when
   * `collectGrants` is called with `{ plans: true }`.
   */
  readonly plans?: readonly PlanGrantee[];
};

function granteeItems(to: Grant["to"]): readonly Grantee[] {
  // SAFETY: to is Grantee | readonly Grantee[]; Array.isArray does not narrow readonly arrays.
  return Array.isArray(to) ? (to as readonly Grantee[]) : [to as Grantee];
}

function relationWhere(
  policy: Policy,
  grant: Grant,
  grantee: Extract<Grantee, { readonly kind: "relation" }>,
): Condition {
  const node = policy.resources.get(grant.permission.resource);
  const where = relationCondition(grantee, node, scopeList(policy.scopes), {
    resources: policy.resources,
    now: { ref: "now" },
  });
  if (where === undefined) {
    throw configError(
      `PermDock CLI: grant ${grant.permission.key} names relation '${grantee.relation}', which ${grant.permission.resource} does not declare`,
    );
  }
  return where;
}

function inheritWhere(
  policy: Policy,
  grant: Grant,
  grantee: Extract<Grantee, { readonly kind: "inherit" }>,
): Condition {
  const where = inheritCondition(
    grantee,
    policy.resources.get(grant.permission.resource),
    policy.resources,
  );
  if (where === undefined) {
    throw configError(
      `PermDock CLI: grant ${grant.permission.key} inherits ${grantee.permission}, which ${grant.permission.resource} cannot reach`,
    );
  }
  return where;
}

/**
 * Only a deny for `oauth-client` actors compiles: Postgres sees `client_id` and
 * `act`, not other actor kinds.
 */
function actorAccess(
  grant: Grant,
  grantee: Extract<Grantee, { readonly kind: "actor" }>,
  others: number,
): RlsAccess {
  if (
    grant.effect !== "deny" ||
    grantee.actor !== "oauth-client" ||
    others > 0
  ) {
    throw configError(
      `PermDock CLI: grant ${grant.permission.key} is limited to an actor grantee; RLS compiles only deny(…, { to: actor('oauth-client') }) on its own, so enforce it in the application`,
    );
  }
  return { kind: "actor", actor: "oauth-client" };
}

function accessOf(
  grant: Grant,
  roles: readonly Extract<Grantee, { readonly kind: "role" }>[],
  anyone: boolean,
): RlsAccess {
  const [held, ...more] = roles;
  if (more.length > 0) {
    throw configError(
      `PermDock CLI: grant ${grant.permission.key} requires several roles at once (${roles.map((item) => item.role).join(", ")}); RLS compiles one role per grant`,
    );
  }
  if (held === undefined) {
    return anyone ? { kind: "anyone" } : { kind: "authenticated" };
  }
  if (typeof held.scope === "object") {
    return { kind: "resource", role: held.role, resource: held.scope.resource };
  }
  return { kind: "role", role: held.role, scope: held.scope };
}

/**
 * Every grant RLS must enforce: role grants and top-level `definePolicy({
 * grants })` alike (`policy.grants` holds both). A grantee Postgres cannot see
 * (plan, actor, bot) fails with the permission named. An `assurance()` grantee
 * on an allow is returned in `assurance` when the caller can compile it (`{
 * assurance: true }`, the supabase table policies); otherwise it fails too.
 */
export function collectGrants(
  policy: Policy,
  options: { readonly assurance?: boolean; readonly plans?: boolean } = {},
): readonly RlsGrant[] {
  return policy.grants.map((grant) => {
    const items = granteeItems(grant.to);
    const roles: Extract<Grantee, { readonly kind: "role" }>[] = [];
    const assurances: AssuranceGrantee[] = [];
    const plans: PlanGrantee[] = [];
    let anyone = true;
    let where = grant.where;
    let delegated: RlsAccess | undefined;
    for (const item of items) {
      switch (item.kind) {
        case "role":
          roles.push(item);
          break;
        case "anyone":
          break;
        case "authenticated":
          anyone = false;
          break;
        case "relation":
          anyone = false;
          where = andConditions(where, relationWhere(policy, grant, item));
          break;
        case "inherit":
          anyone = false;
          where = andConditions(where, inheritWhere(policy, grant, item));
          break;
        case "actor":
          delegated = actorAccess(grant, item, items.length - 1);
          break;
        case "assurance":
          if (options.assurance === true && grant.effect === "allow") {
            anyone = false;
            assurances.push(item);
            break;
          }
          throw configError(
            `PermDock CLI: grant ${grant.permission.key} is limited to an assurance grantee, which RLS compiles only on an allow in the supabase dialect's table policies; enforce it in the application`,
          );
        case "bot":
          throw configError(
            `PermDock CLI: grant ${grant.permission.key} is limited to a bot grantee, which reads the request's bot check that Postgres never sees; enforce it in the application`,
          );
        case "plan":
          if (options.plans === true) {
            anyone = false;
            plans.push(item);
            break;
          }
          throw configError(
            `PermDock CLI: grant ${grant.permission.key} is limited to a plan grantee, which RLS compiles only with rls.plans (the table of each tenant's active plans); set rls.plans or enforce it in the application`,
          );
        default: {
          const exhaustive: never = item;
          return exhaustive;
        }
      }
    }
    const access = delegated ?? accessOf(grant, roles, anyone);
    const label =
      access.kind === "role" || access.kind === "resource"
        ? access.role
        : access.kind;
    return {
      grant,
      label,
      access,
      ...(where === undefined ? {} : { where }),
      ...(assurances.length === 0 ? {} : { assurance: assurances }),
      ...(plans.length === 0 ? {} : { plans }),
    };
  });
}

/**
 * The declared roles a custom role may draw grants from: the custom-role
 * ceiling.
 */
export function assignableRoles(policy: Policy): readonly string[] {
  return [...roleNames(policy)]
    .toSorted()
    .filter(
      (name) =>
        policy.rolesByName.get(name)?.assignable ??
        listRoles(policy.vocabulary.roles).some(
          (leaf) => leaf.key === name && leaf.assignable,
        ),
    );
}

/**
 * Declared role names (bindings and `defineRoles` leaves) plus any role a
 * top-level grant names.
 */
export function roleNames(policy: Policy): readonly string[] {
  const names = new Set(policy.roles.map((item) => item.name));
  for (const leaf of listRoles(policy.vocabulary.roles)) {
    names.add(leaf.key);
  }
  for (const item of collectGrants(policy, { assurance: true, plans: true })) {
    if (item.access.kind === "role" || item.access.kind === "resource") {
      names.add(item.access.role);
    }
  }
  return [...names];
}
