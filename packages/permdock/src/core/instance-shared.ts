import type { CustomRoleLookup } from "./custom-roles.ts";
import type { HeldSlot } from "./evaluate/state.ts";
import type { Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";

import { boundedGet } from "./bounded-map.ts";

/** What the instances of one team derive from a subject. */
export type TeamShared = { readonly held: WeakMap<Subject, HeldSlot> };

/**
 * What an instance and the instances `tenant()`, `team()`, `simulate()` and
 * `derive()` build from it derive once and share. Every value is a pure
 * function of the policy, the custom roles behind `lookup` and its key, and
 * never of the clock. The store belongs to the instance that created it and is
 * dropped with it.
 */
export type InstanceShared = {
  /** The custom roles every value was derived with. */
  readonly lookup: CustomRoleLookup;
  readonly teams: Map<string | undefined, TeamShared>;
  /**
   * The subject `tenant(id)` builds from each subject, by id: the same object
   * for the same id, so what a tenant view derived serves the next view.
   */
  readonly scoped: WeakMap<Subject, Map<string, Subject>>;
};

/** `shared` when it was derived with `lookup`, else a new store. */
export function sharedFor(
  shared: InstanceShared | undefined,
  lookup: CustomRoleLookup,
): InstanceShared {
  return shared?.lookup === lookup
    ? shared
    : { lookup, teams: new Map(), scoped: new WeakMap() };
}

export function teamShared(
  shared: InstanceShared,
  within: Within | undefined,
): TeamShared {
  return boundedGet(
    shared.teams,
    within === undefined
      ? undefined
      : JSON.stringify([within.scope, within.id]),
    () => ({ held: new WeakMap() }),
  );
}

/** The slot of `subject`, which the caller guarantees is frozen. */
export function heldSlot(shared: TeamShared, subject: Subject): HeldSlot {
  let slot = shared.held.get(subject);
  if (slot === undefined) {
    slot = { subject, roles: undefined, whole: undefined };
    shared.held.set(subject, slot);
  }
  return slot;
}

/** The subject of `subject` in tenant `id`, built by `create` once. */
export function scopedSubject(
  shared: InstanceShared,
  subject: Subject,
  id: string,
  create: () => Subject,
): Subject {
  let byId = shared.scoped.get(subject);
  if (byId === undefined) {
    byId = new Map();
    shared.scoped.set(subject, byId);
  }
  return boundedGet(byId, id, create);
}
