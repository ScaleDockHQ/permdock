import type { DenialReason } from "./decision.ts";
import type { Permission, PermissionTree } from "./permission-types.ts";
import type { Grant, PolicyDelegation } from "./policy-types.ts";
import type { Actor, Delegation, GnapAccess, Subject } from "./subject.ts";

import { canonicalJson } from "./canonical-json.ts";
import { compact, isRecord } from "./compact.ts";
import { matchGrantee } from "./grantee-match.ts";
import { flattenGrantee } from "./grantee.ts";
import { annotationsFor, formerScopes } from "./permission-leaf.ts";
import { findPermission } from "./permission-registry.ts";
import { isActive } from "./validity.ts";

type DelegatedPermission = Pick<Permission, "scope" | "resource" | "action">;

/**
 * The permission's scope and any scope it was renamed from: tokens issued
 * before a rename keep working.
 */
function scopeNames(permission: DelegatedPermission): readonly string[] {
  return [permission.scope, ...formerScopes(permission)];
}

/**
 * Whether a delegated caller may use a permission its principal holds, through
 * OAuth `scopes`, RFC 9396 `authorizationDetails` or GNAP `access`. `undefined`
 * means covered; otherwise the denial reason `decide` would add.
 */
export function coveredByDelegation(
  permission: DelegatedPermission,
  delegation: Delegation | undefined,
  resourceId?: string,
  hasActor = false,
): DenialReason | undefined {
  const unscoped = hasActor ? "no-delegation" : undefined;
  if (delegation === undefined) {
    return unscoped;
  }
  const hasScopes = delegation.scopes !== undefined;
  const hasDetails = delegation.authorizationDetails !== undefined;
  const hasAccess = delegation.access !== undefined;
  if (!hasScopes && !hasDetails && !hasAccess) {
    return unscoped;
  }
  const emptyScopes = hasScopes && (delegation.scopes?.length ?? 0) === 0;
  const emptyAccess = hasAccess && (delegation.access?.length ?? 0) === 0;
  if (emptyScopes && !hasDetails && !hasAccess) {
    return "no-delegation";
  }
  if (emptyAccess && !hasScopes && !hasDetails) {
    return "no-delegation";
  }
  if (emptyScopes && emptyAccess && !hasDetails) {
    return "no-delegation";
  }
  const scopes = scopeNames(permission);
  const scopeOk =
    delegation.scopes?.some((scope) => scopes.includes(scope)) ?? false;
  const detailOk =
    delegation.authorizationDetails?.some((detail) => {
      if (detail.type !== permission.resource) {
        return false;
      }
      const identifier: unknown = detail["identifier"];
      if (
        identifier !== undefined &&
        (typeof identifier !== "string" || identifier !== resourceId)
      ) {
        return false;
      }
      const actions: unknown = detail.actions;
      if (actions === undefined) {
        return true;
      }
      return Array.isArray(actions) && actions.includes(permission.action);
    }) ?? false;
  const accessOk = accessCovers(permission, delegation.access, resourceId);
  if (scopeOk || detailOk || accessOk) {
    return undefined;
  }
  return "not-delegated";
}

/**
 * A `readOnly` actor never uses a permission without `readOnlyHint`, delegated
 * or not.
 */
export function readOnlyActorRefuses(
  actor: Actor | undefined,
  permission: Permission,
): boolean {
  return actor?.readOnly === true && !annotationsFor(permission).readOnlyHint;
}

export function interactiveOnlyRefuses(
  subject: Pick<Subject, "actor" | "delegation">,
  permission: Permission,
): boolean {
  return (
    permission.meta.interactiveOnly === true &&
    (subject.actor !== undefined || subject.delegation !== undefined)
  );
}

/**
 * Whether an `agent` actor may call the tool `name`: its `tools` list names it.
 * An agent without a `tools` list and any other actor kind are not restricted
 * here; a `tools` value that is not a list of strings refuses every tool.
 */
export function actorMayCallTool(
  actor: Actor | undefined,
  name: string,
): boolean {
  if (actor?.kind !== "agent" || !Object.hasOwn(actor, "tools")) {
    return true;
  }
  const tools = actor["tools"];
  return (
    Array.isArray(tools) &&
    tools.some((tool: unknown) => typeof tool === "string" && tool === name)
  );
}

export function coversRequirements(
  tree: PermissionTree,
  requires: readonly string[] | undefined,
  delegation: Delegation | undefined,
  resourceId?: string,
  hasActor = false,
): boolean {
  return (requires ?? []).every((key) => {
    const leaf = findPermission(tree, key);
    return (
      leaf !== undefined &&
      coveredByDelegation(leaf, delegation, resourceId, hasActor) === undefined
    );
  });
}

export function requiresStandIn(grant: Grant): boolean {
  return (
    (grant.requires ?? []).length > 0 &&
    annotationsFor(grant.permission).readOnlyHint &&
    !flattenGrantee(grant.to).some((item) => item.kind === "role")
  );
}

function accessCovers(
  permission: DelegatedPermission,
  access: readonly GnapAccess[] | undefined,
  resourceId: string | undefined,
): boolean {
  if (access === undefined) {
    return false;
  }
  return access.some((entry) => {
    if (typeof entry === "string") {
      return scopeNames(permission).includes(entry);
    }
    if (entry === null || typeof entry !== "object") {
      return false;
    }
    const type = entry["type"];
    if (typeof type !== "string" || !typeMatches(type, permission.resource)) {
      return false;
    }
    // A present field of the wrong type narrows nothing, so it covers nothing.
    const actions = entry["actions"];
    if (
      actions !== undefined &&
      (!Array.isArray(actions) || !actions.includes(permission.action))
    ) {
      return false;
    }
    const identifier = entry["identifier"];
    if (
      identifier !== undefined &&
      (typeof identifier !== "string" || identifier !== resourceId)
    ) {
      return false;
    }
    return true;
  });
}

function typeMatches(type: string, resource: string): boolean {
  if (type === resource) {
    return true;
  }
  return type.endsWith(`/${resource}`);
}

/**
 * Whether the subject's principal is a `from` of the delegation: every item
 * matches, with roles checked against the roles the principal holds here
 * (`matchGrantee` leaves role holding to the caller) and nothing that needs a
 * row.
 */
function handsOver(
  delegation: PolicyDelegation,
  subject: Subject,
  heldRoles: ReadonlySet<string>,
  now: number,
): boolean {
  const items = flattenGrantee(delegation.from);
  if (items.length === 0 || subject.principal === null) {
    return false;
  }
  return items.every((item) => {
    if (item.kind === "role") {
      return heldRoles.has(item.role);
    }
    if (item.kind === "relation") {
      return false;
    }
    const match = matchGrantee(item, subject, now, undefined);
    return match.matched && match.where === undefined;
  });
}

/**
 * The permission keys the policy's delegations let `subject.actor` use for
 * `subject.principal` right now: the union over every active delegation whose
 * `to` matches the actor and whose `from` the principal holds. `undefined` when
 * none applies, so the call falls back to the token delegation alone. An actor
 * with `readOnly: true` gets only each delegation's read-only keys. Attenuation
 * only: a key here still needs a matching allow and no deny.
 */
export function delegatedPermissions(
  delegations: readonly PolicyDelegation[] | undefined,
  subject: Subject,
  heldRoles: ReadonlySet<string>,
  now: number,
): ReadonlySet<string> | undefined {
  const actor = subject.actor;
  if (actor === undefined || delegations === undefined) {
    return undefined;
  }
  let keys: Set<string> | undefined;
  for (const delegation of delegations) {
    if (
      delegation.to.kind !== actor.kind ||
      (delegation.to.id !== undefined && delegation.to.id !== actor.id) ||
      (delegation.to.client !== undefined &&
        delegation.to.client !== actor.client) ||
      !isActive(delegation.validity, now) ||
      !handsOver(delegation, subject, heldRoles, now)
    ) {
      continue;
    }
    keys ??= new Set<string>();
    for (const key of actor.readOnly === true
      ? delegation.readOnly
      : delegation.permissions) {
      keys.add(key);
    }
  }
  return keys;
}

function stringList(value: unknown): readonly string[] {
  return Array.isArray(value) &&
    value.every((item: unknown) => typeof item === "string")
    ? value
    : [];
}

function listOf(value: unknown): readonly unknown[] {
  return Array.isArray(value) ? value : [];
}

/**
 * The actions both sides allow: a side without `actions` allows every action.
 * `undefined` when they share none or a side's `actions` is not a list of
 * strings.
 */
function meetActions(
  parent: unknown,
  child: unknown,
): readonly string[] | "any" | undefined {
  if (parent === undefined && child === undefined) {
    return "any";
  }
  const mine = stringList(parent);
  const theirs = stringList(child);
  if (
    (parent !== undefined && mine.length === 0) ||
    (child !== undefined && theirs.length === 0)
  ) {
    return undefined;
  }
  if (parent === undefined || child === undefined) {
    return [...new Set(parent === undefined ? theirs : mine)];
  }
  const kept = [...new Set(theirs.filter((action) => mine.includes(action)))];
  return kept.length === 0 ? undefined : kept;
}

/**
 * One entry both `parent` and `child` cover, or `undefined` when they share
 * nothing: the same `type`, the actions both list, one `identifier`, and every
 * other member equal where both carry it. A member of the wrong type covers
 * nothing, as in `coveredByDelegation`.
 */
function meetEntry(
  parent: Readonly<Record<string, unknown>>,
  child: Readonly<Record<string, unknown>>,
): Record<string, unknown> | undefined {
  const type = child["type"];
  if (typeof type !== "string" || parent["type"] !== type) {
    return undefined;
  }
  const actions = meetActions(parent["actions"], child["actions"]);
  if (actions === undefined) {
    return undefined;
  }
  const out: Record<string, unknown> = {};
  for (const key of new Set([...Object.keys(parent), ...Object.keys(child)])) {
    const mine = parent[key];
    const theirs = child[key];
    const value = theirs ?? mine;
    if (key === "actions" || value === undefined) {
      continue;
    }
    const differs =
      mine !== undefined &&
      theirs !== undefined &&
      canonicalJson(mine) !== canonicalJson(theirs);
    if (differs || (key === "identifier" && typeof value !== "string")) {
      return undefined;
    }
    out[key] = value;
  }
  if (actions !== "any") {
    out["actions"] = actions;
  }
  return out;
}

/**
 * The entries of one delegation dimension both sides cover, in the child's
 * order and without repeats. A string is kept when the parent lists it; an
 * object is matched against each of the parent's objects.
 */
function meetList(
  parent: readonly unknown[],
  child: readonly unknown[],
): unknown[] {
  const seen = new Set<string>();
  const out: unknown[] = [];
  const keep = (entry: unknown): void => {
    const key = canonicalJson(entry);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(entry);
    }
  };
  for (const theirs of child) {
    if (typeof theirs === "string") {
      if (parent.includes(theirs)) {
        keep(theirs);
      }
      continue;
    }
    if (!isRecord(theirs)) {
      continue;
    }
    for (const mine of parent) {
      const met = isRecord(mine) ? meetEntry(mine, theirs) : undefined;
      if (met !== undefined) {
        keep(met);
      }
    }
  }
  return out;
}

function chainEntries(chain: unknown): readonly unknown[] {
  if (chain === undefined) {
    return [];
  }
  return Array.isArray(chain) ? chain : [chain];
}

/**
 * The delegation an actor passes on to the next hop: `child`, cut down to what
 * `parent` also delegates. `scopes`, `authorizationDetails` and `access` are
 * intersected one by one, and `chain` is the parent's entries followed by the
 * child's. A dimension only one side names is dropped, and so is an entry of
 * the wrong type; a side that names no dimension passes on nothing. The result
 * never covers a permission that `parent` or `child` does not cover.
 *
 * Scopes compare by name: a coarse `oauthScopes` scope on one side does not
 * match the permission scopes it stands for on the other.
 */
export function attenuate(parent: Delegation, child: Delegation): Delegation {
  const mine: Delegation = isRecord(parent) ? parent : {};
  const theirs: Delegation = isRecord(child) ? child : {};
  const scopes =
    mine.scopes === undefined || theirs.scopes === undefined
      ? undefined
      : meetList(stringList(mine.scopes), stringList(theirs.scopes));
  const details =
    mine.authorizationDetails === undefined ||
    theirs.authorizationDetails === undefined
      ? undefined
      : meetList(
          listOf(mine.authorizationDetails).filter(isRecord),
          listOf(theirs.authorizationDetails).filter(isRecord),
        );
  const access =
    mine.access === undefined || theirs.access === undefined
      ? undefined
      : meetList(listOf(mine.access), listOf(theirs.access));
  const chain = [...chainEntries(mine.chain), ...chainEntries(theirs.chain)];
  const nothing =
    scopes === undefined && details === undefined && access === undefined;
  return compact<Delegation>({
    scopes: nothing ? [] : scopes,
    authorizationDetails: details,
    access,
    chain: chain.length === 0 ? undefined : chain,
  });
}
