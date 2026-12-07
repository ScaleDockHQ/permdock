import type { CustomGrant } from "./custom-roles.ts";
import type { Permission } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";
import type { ExpandedSnapshot } from "./snapshot-types.ts";
import type { CustomRole, Subject } from "./subject.ts";

import { flattenGrantee } from "./grantee.ts";
import { findPermission, listPermissions } from "./permission-registry.ts";
import { keyHolding } from "./requires-conditions.ts";
import { rootScope, scopeList } from "./scopes.ts";

/**
 * The sets of keys under which a grant on a row could give `key`: one set per
 * allow to a relation, to `authenticated()` or `anyone()`, or inherited from
 * another permission (followed through that permission's own grants). The
 * subject could hold `key` on some row of a tenant when it holds every key of
 * one set there, through a role or globally. An empty set means any member.
 * Role grants are left out: the role holders answer for them. Denies are not
 * subtracted, since a deny on some rows leaves others.
 */
export function reachRequirements(
  policy: Policy,
  key: string,
): readonly (readonly string[])[] {
  return minimal(walk(policy, key, new Set()));
}

function walk(
  policy: Policy,
  key: string,
  seen: ReadonlySet<string>,
): readonly (readonly string[])[] {
  if (seen.has(key)) {
    return [];
  }
  const next = new Set([...seen, key]);
  const sets: (readonly string[])[] = [];
  for (const grant of policy.index.grantsByKey.get(key) ?? []) {
    if (grant.effect !== "allow" || grant.breakGlass !== undefined) {
      continue;
    }
    const own = grant.requires ?? [];
    for (const item of flattenGrantee(grant.to)) {
      switch (item.kind) {
        case "inherit": {
          sets.push([...own, item.permission]);
          for (const set of walk(policy, item.permission, next)) {
            sets.push([...own, ...set]);
          }
          break;
        }
        case "anyone":
        case "authenticated":
        case "relation": {
          sets.push(own);
          break;
        }
        case "role":
        case "plan":
        case "actor":
        case "assurance":
        case "bot": {
          break;
        }
        default: {
          const unreachable: never = item;
          return unreachable;
        }
      }
    }
  }
  return sets;
}

/** Sorted, without duplicates, and without a set another set is part of. */
function minimal(
  sets: readonly (readonly string[])[],
): readonly (readonly string[])[] {
  const unique = new Map<string, readonly string[]>();
  for (const set of sets) {
    const sorted = [...new Set(set)].toSorted();
    unique.set(sorted.join("\n"), sorted);
  }
  const all = [...unique.values()].toSorted(
    (a, b) => a.length - b.length || a.join("\n").localeCompare(b.join("\n")),
  );
  const kept: (readonly string[])[] = [];
  for (const set of all) {
    if (!kept.some((smaller) => smaller.every((item) => set.includes(item)))) {
      kept.push(set);
    }
  }
  return kept;
}

/** What `reachablePermissionsOf` reads besides the policy and snapshot. */
export type ReachInput = {
  readonly subject: Subject;
  readonly tenant: string;
  readonly now: number;
  readonly customRoles: readonly CustomRole[];
  readonly customGrants: readonly CustomGrant[];
};

/**
 * The permissions the subject could hold on some row of `input.tenant`:
 * `granted`, every key a role allows there with or without a row condition, and
 * every key `reachRequirements` reaches. A ceiling to mint credentials against,
 * never a decision.
 */
export function reachablePermissionsOf(
  policy: Policy,
  snapshot: ExpandedSnapshot,
  granted: readonly Permission[],
  input: ReachInput,
): readonly Permission[] {
  const root = rootScope(scopeList(policy.scopes));
  const keys = new Set(granted.map((permission) => permission.key));
  for (const entry of snapshot.grants) {
    const membership = entry.membership;
    if (
      entry.effect === "allow" &&
      entry.role !== null &&
      (membership === undefined ||
        (membership.scope === root && membership.id === input.tenant))
    ) {
      keys.add(entry.permission);
    }
  }
  const held = new Map<string, boolean>();
  const holds = (key: string): boolean => {
    const known = held.get(key);
    if (known !== undefined) {
      return known;
    }
    const holding = keyHolding(
      policy,
      input.subject,
      key,
      input.now,
      input.customRoles,
      input.customGrants,
    );
    const answer =
      holding === true ||
      (root !== undefined && holding.get(root)?.has(input.tenant) === true);
    held.set(key, answer);
    return answer;
  };
  const member =
    root !== undefined &&
    (input.subject.principal?.memberships ?? []).some(
      (membership) =>
        membership.scope === root && membership.id === input.tenant,
    );
  const listed: Permission[] = [];
  for (const permission of listPermissions(policy.permissions)) {
    if (
      keys.has(permission.key) ||
      (member &&
        reachRequirements(policy, permission.key).some((set) =>
          set.every(holds),
        ))
    ) {
      const found = findPermission(policy.permissions, permission.key);
      if (found !== undefined) {
        listed.push(found);
      }
    }
  }
  return listed;
}
