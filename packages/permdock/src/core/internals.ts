import type { Assignable } from "./assignable.ts";
import type { CustomGrant } from "./custom-roles.ts";
import type { Decision } from "./decision.ts";
import type { InstanceEnv } from "./instance-env.ts";
import type { DecideOptions, PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";
import type { RelationCache, RelationReader } from "./relations.ts";
import type { Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";

/**
 * Narrow internal capabilities needed to evaluate decisions and simulations
 * quietly against the underlying policy, subject and clock.
 */
export type DecideInternals = {
  /** The server instance itself, which a wrapper (the PDP adapter) forwards. */
  readonly instance: PermDock;
  readonly policy: Policy;
  readonly subject: Subject;
  readonly env: InstanceEnv;
  readonly within: Within | undefined;
  /** The decision clock in epoch seconds. */
  readonly now: () => number;
  /**
   * Runs `run` with a decide function that evaluates quietly, as `simulate`
   * does, and emits one simulate event for every check it made.
   */
  readonly simulateWith: <T>(
    run: (
      decide: (
        permission: Permission,
        data: unknown,
        how?: Pick<
          DecideOptions,
          "operation" | "trusted" | "boundary" | "untrusted"
        >,
      ) => Decision,
    ) => T,
  ) => T;
};

/**
 * Narrow internal capabilities needed to enumerate holders, memberships, custom
 * grants, relations and assignable roles or permissions.
 */
export type ListInternals = {
  readonly policy: Policy;
  readonly subject: Subject;
  readonly env: InstanceEnv;
  readonly within: Within | undefined;
  /** The decision clock in epoch seconds. */
  readonly now: () => number;
  readonly customGrants: readonly CustomGrant[];
  readonly relations: RelationReader;
  readonly relationCache: RelationCache;
  /**
   * What the subject may hand out in a tenant (or managing-scope instance), or
   * globally for `undefined`.
   */
  readonly assignable: (
    tenant: string | undefined,
    scope?: string,
  ) => Assignable;
};

/**
 * Narrow internal capabilities needed to derive scoped or updated server
 * instances while preserving relation caches and policy context.
 */
export type DeriveInternals = {
  readonly instance: PermDock;
  readonly policy: Policy;
  readonly subject: Subject;
  readonly env: InstanceEnv;
  readonly within: Within | undefined;
  readonly relationCache: RelationCache;
};

/**
 * What a feature function needs from a server instance beyond its public
 * members: the policy, the environment it was built with and its caches.
 * Feature functions (`decideCredential(permdock, …)`, `whoCan(permdock, …)`)
 * read it, so `getPermDock` never references their modules and a bundler drops
 * every feature an app does not call.
 */
export type InstanceInternals = DecideInternals &
  ListInternals &
  DeriveInternals;

/**
 * Any instance a feature function accepts: a server `PermDock`, one built from
 * a snapshot, or an adapter's wrapper such as `PdpPermDock`.
 */
export type InstanceHandle = { readonly subject: Subject };

// Symbol.for: one key across copies of this module, so a free function
// imported from one entry reads an instance built by another.
const INTERNALS = Symbol.for("permdock.internals");

/**
 * Attaches `internals` to `instance` as a non-enumerable member; call before
 * freezing.
 */
export function attachInternals(
  instance: object,
  internals: InstanceInternals,
): void {
  Object.defineProperty(instance, INTERNALS, { value: internals });
}

// Copies non-enumerable server internals from `source` onto `target` when
// present so wrappers never cause feature functions to fall back to `unsupported`.
export function forwardInternals<T extends object>(
  source: InstanceHandle,
  target: T,
): T {
  const internals = internalsOf(source);
  if (internals !== undefined) {
    attachInternals(target, internals);
  }
  return target;
}

/**
 * The internals of a server instance, or `undefined` for an instance built from
 * a snapshot or one that is not PermDock's. A feature function treats
 * `undefined` as a check it cannot answer and denies with `unsupported`.
 */
export function internalsOf(
  permdock: InstanceHandle,
): InstanceInternals | undefined {
  const value: unknown = Reflect.get(permdock, INTERNALS);
  // SAFETY: attachInternals is the only writer of INTERNALS and stores an InstanceInternals.
  return value === undefined ? undefined : (value as InstanceInternals);
}

// Narrow internal capability readers; each narrows the return type without copying.
export function decideInternalsOf(
  permdock: InstanceHandle,
): DecideInternals | undefined {
  return internalsOf(permdock);
}

export function listInternalsOf(
  permdock: InstanceHandle,
): ListInternals | undefined {
  return internalsOf(permdock);
}

export function deriveInternalsOf(
  permdock: InstanceHandle,
): DeriveInternals | undefined {
  return internalsOf(permdock);
}
