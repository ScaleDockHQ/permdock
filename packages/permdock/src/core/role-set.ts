import type { Denial } from "./decision.ts";
import type { InstanceHandle } from "./internals.ts";
import type {
  RoleChange,
  RoleChangeDecision,
  RoleChangeOptions,
  RoleChangeTarget,
} from "./ownership.ts";
import type { Role } from "./vocabulary.ts";

import { isReadonlyArray } from "./compact.ts";
import { freezeDeep } from "./freeze.ts";
import { internalsOf } from "./internals.ts";
import { decideRoleChange } from "./ownership.ts";

/**
 * The target of a role set or replacement: `roles` is required, because the
 * change is the difference from what the target holds now.
 */
export type RoleSetTarget = RoleChangeTarget & {
  /** The roles the target holds in the instance now, from the store. */
  readonly roles: readonly string[];
};

type RoleSetBase = {
  /** Ids of the instance's ancestor scopes; a holder there may assign here. */
  readonly within?: Readonly<Record<string, string>>;
  readonly target: RoleSetTarget;
  /**
   * How many principals hold each role in the instance now, by role name. A
   * role with `min`, `max` or `transferOnly` missing here is denied.
   */
  readonly holders?: Readonly<Record<string, number>>;
};

type RoleSetPlace =
  | {
      /** The scope the roles are held at (a declared name or alias). */
      readonly scope: string;
      /** The scope instance. */
      readonly id: string;
    }
  | { readonly scope: "global"; readonly id?: undefined };

/** Every role the target should hold in one scope instance afterwards. */
export type RoleSet = RoleSetBase &
  RoleSetPlace & {
    /** The roles the target holds afterwards: Role leaves or declared names. */
    readonly roles: readonly (string | Role)[];
  };

/** One role the target holds swapped for another in one scope instance. */
export type RoleReplacement = RoleSetBase &
  RoleSetPlace & {
    /** The role the target holds now; it must be in `target.roles`. */
    readonly from: string | Role;
    /** The role the target holds afterwards. */
    readonly to: string | Role;
  };

/**
 * `assign` and `revoke` are the role names the change adds and removes;
 * `changes` holds one `decideRoleChange` answer per name, revokes first.
 * `granted` only when every one of them is; `denied` lists every denial.
 */
export type RoleSetDecision =
  | {
      readonly outcome: "granted";
      readonly assign: readonly string[];
      readonly revoke: readonly string[];
      readonly changes: readonly RoleChangeDecision[];
    }
  | {
      readonly outcome: "denied";
      readonly assign: readonly string[];
      readonly revoke: readonly string[];
      readonly changes: readonly RoleChangeDecision[];
      readonly denials: readonly Denial[];
    };

/**
 * A role's name from a Role leaf or a declared name; `undefined` for anything
 * else.
 */
export function nameOf(role: unknown): string | undefined {
  if (typeof role === "string") {
    return role === "" ? undefined : role;
  }
  if (role !== null && typeof role === "object" && "key" in role) {
    return typeof role.key === "string" && role.key !== ""
      ? role.key
      : undefined;
  }
  return undefined;
}

function refuse(
  reason: Denial["reason"],
  role: string | null = null,
  detail?: unknown,
): RoleSetDecision {
  return freezeDeep({
    outcome: "denied" as const,
    assign: [],
    revoke: [],
    changes: [],
    denials: [
      detail === undefined ? { role, reason } : { role, reason, detail },
    ],
  });
}

function heldNames(target: unknown): readonly string[] | undefined {
  if (target === null || typeof target !== "object" || !("roles" in target)) {
    return undefined;
  }
  const roles = target.roles;
  return isReadonlyArray(roles) &&
    roles.every((role) => typeof role === "string")
    ? roles
    : undefined;
}

/**
 * The scope and instance of a set, or `undefined` when they are malformed: a
 * named scope needs an `id`, `global` takes none.
 */
function placeOf(input: RoleSetPlace): RoleSetPlace | undefined {
  if (input.scope === "global") {
    return input.id === undefined ? { scope: "global" } : undefined;
  }
  return typeof input.scope === "string" &&
    typeof input.id === "string" &&
    input.id !== ""
    ? { scope: input.scope, id: input.id }
    : undefined;
}

function holderCount(
  holders: RoleSet["holders"],
  role: string,
): number | undefined {
  return holders !== null &&
    typeof holders === "object" &&
    Object.hasOwn(holders, role)
    ? holders[role]
    : undefined;
}

/**
 * Whether the subject of `permdock` may leave the target holding exactly
 * `set.roles` in one scope instance. Each role the target loses is a revoke
 * checked against its current roles; each role it gains is an assign checked
 * against the roles it holds afterwards, so `exclusiveWith` sees the final set.
 * Every change runs `decideRoleChange` with the same rules; the set is granted
 * only when all are. It never writes. A malformed set or a missing
 * `target.roles` denies with `validation`.
 */
export function decideRoleSet(
  permdock: InstanceHandle,
  set: RoleSet,
  options: RoleChangeOptions = {},
): RoleSetDecision {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return refuse("unsupported");
  }
  if (internals.subject.principal === null) {
    return refuse("anonymous");
  }
  if (set === null || typeof set !== "object") {
    return refuse("validation");
  }
  const held = heldNames(set.target);
  const place = placeOf(set);
  if (
    held === undefined ||
    place === undefined ||
    !isReadonlyArray(set.roles)
  ) {
    return refuse("validation");
  }
  const wanted: string[] = [];
  for (const role of set.roles) {
    const name = nameOf(role);
    if (name === undefined) {
      return refuse("validation");
    }
    wanted.push(name);
  }
  const after = [...new Set(wanted)];
  const revoke = [...new Set(held)].filter((role) => !after.includes(role));
  const assign = after.filter((role) => !held.includes(role));
  const change = (
    kind: "assign" | "revoke",
    role: string,
    roles: readonly string[],
  ): RoleChangeDecision => {
    const holders = holderCount(set.holders, role);
    const base = {
      kind,
      role,
      ...(set.within === undefined ? {} : { within: set.within }),
      target: { ...set.target, roles },
      ...(holders === undefined ? {} : { holders }),
    };
    const request: RoleChange =
      place.id === undefined
        ? { ...base, scope: "global" }
        : { ...base, scope: place.scope, id: place.id };
    return decideRoleChange(permdock, request, options);
  };
  const changes = [
    ...revoke.map((role) => change("revoke", role, held)),
    ...assign.map((role) =>
      change(
        "assign",
        role,
        after.filter((other) => other !== role),
      ),
    ),
  ];
  const denials = changes.flatMap((decision) =>
    decision.outcome === "denied" ? decision.denials : [],
  );
  return freezeDeep(
    denials.length === 0
      ? { outcome: "granted" as const, assign, revoke, changes }
      : { outcome: "denied" as const, assign, revoke, changes, denials },
  );
}

/**
 * Whether the subject of `permdock` may swap the target's `from` role for `to`
 * in one scope instance: `decideRoleSet` with `from` taken out of
 * `target.roles` and `to` put in. `from` must be held now and differ from `to`,
 * or the replacement denies with `validation`.
 */
export function decideRoleReplacement(
  permdock: InstanceHandle,
  replacement: RoleReplacement,
  options: RoleChangeOptions = {},
): RoleSetDecision {
  if (replacement === null || typeof replacement !== "object") {
    return refuse("validation");
  }
  const from = nameOf(replacement.from);
  const to = nameOf(replacement.to);
  const held = heldNames(replacement.target);
  const place = placeOf(replacement);
  if (
    from === undefined ||
    to === undefined ||
    held === undefined ||
    place === undefined
  ) {
    return refuse("validation");
  }
  if (from === to) {
    return refuse("validation", from, { from, to });
  }
  if (!held.includes(from)) {
    return refuse("validation", from, { held: false });
  }
  return decideRoleSet(
    permdock,
    {
      ...place,
      roles: [...held.filter((role) => role !== from), to],
      target: replacement.target,
      ...(replacement.within === undefined
        ? {}
        : { within: replacement.within }),
      ...(replacement.holders === undefined
        ? {}
        : { holders: replacement.holders }),
    },
    options,
  );
}
