import type { Decision, DenialReason } from "./decision.ts";
import type { PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";

import { compact, isRecord } from "./compact.ts";
import { decideInternalsOf } from "./internals.ts";
import { isPermission, listPermissions } from "./permission-registry.ts";

/** A single leaf's decision for one row. */
export type ActionOutcome = {
  readonly permission: Permission;
  readonly outcome: Decision["outcome"];
  readonly decision: Decision;
  /** The primary denial reason when `outcome` is `"denied"`. */
  readonly reason?: DenialReason;
};

/** The outcomes of every asked-for leaf on one row. */
export type RowActions<T = unknown> = {
  readonly row: T;
  readonly actions: readonly ActionOutcome[];
};

export type DecideActionsOptions = {
  /** Scope the decisions to one tenant id. */
  readonly tenant?: string;
  /** Decide as a call from a run that has read outside content. */
  readonly untrusted?: boolean;
};

/**
 * A resource subtree, one permission leaf, or a list of leaves (including a
 * named action set).
 */
export type ActionSet =
  | Permission
  | readonly Permission[]
  | { readonly [key: string]: unknown };

function resolveLeaves(input: ActionSet): readonly Permission[] {
  const seen = new Set<string>();
  const out: Permission[] = [];
  const push = (leaf: Permission): void => {
    if (!seen.has(leaf.key)) {
      seen.add(leaf.key);
      out.push(leaf);
    }
  };
  if (Array.isArray(input)) {
    for (const item of input) {
      if (isPermission(item)) {
        push(item);
      }
    }
    return out;
  }
  if (isPermission(input)) {
    push(input);
    return out;
  }
  if (isRecord(input)) {
    // SAFETY: input is a plain record matching the permission-tree shape listPermissions walks.
    for (const leaf of listPermissions(input as never)) {
      push(leaf);
    }
  }
  return out;
}

function outcomeOf(permission: Permission, decision: Decision): ActionOutcome {
  const reason =
    decision.outcome === "denied" ? decision.denials[0]?.reason : undefined;
  return Object.freeze(
    compact<ActionOutcome>({
      permission,
      outcome: decision.outcome,
      decision,
      reason,
    }),
  );
}

function denied(reason: DenialReason): Decision {
  return Object.freeze({
    outcome: "denied",
    denials: Object.freeze([Object.freeze({ role: null, reason })]),
    alternatives: Object.freeze([]),
  });
}

/**
 * Decides every leaf in `leaves` for every row in `rows`. Prefetches relations
 * once per leaf, consumes no limit, opens no approval request and emits one
 * `simulate` event. Answers `granted`, `approval-required` or `denied` (with
 * its primary reason) per row and leaf.
 */
export async function decideActions<T>(
  permdock: PermDock,
  leaves: ActionSet,
  rows: readonly T[],
  options: DecideActionsOptions = {},
): Promise<readonly RowActions<T>[]> {
  const list = resolveLeaves(leaves);
  const items: readonly T[] = Array.isArray(rows) ? rows : [];
  if (items.length === 0) {
    return Object.freeze([]);
  }
  const tenant =
    isRecord(options) && typeof options.tenant === "string"
      ? options.tenant
      : undefined;
  const untrusted = isRecord(options) && options.untrusted === true;
  const target = tenant === undefined ? permdock : permdock.tenant(tenant);
  for (const leaf of list) {
    // oxlint-disable-next-line no-await-in-loop -- prefetch populates one shared cache per instance
    await target.prefetchRelations(leaf, items);
  }
  const internals = decideInternalsOf(target);
  const decideOptions = untrusted ? { untrusted: true as const } : undefined;
  if (internals !== undefined) {
    const results: readonly RowActions<T>[] = internals.simulateWith((decide) =>
      items.map((row) =>
        Object.freeze({
          row,
          actions: Object.freeze(
            list.map((leaf) =>
              outcomeOf(leaf, decide(leaf, row, decideOptions)),
            ),
          ),
        }),
      ),
    );
    return Object.freeze(results);
  }
  // Client / snapshot instance: evaluate through simulate() in one call.
  const pairs: [Permission, unknown][] = [];
  for (const row of items) {
    for (const leaf of list) {
      pairs.push([leaf, row]);
    }
  }
  const decisions = pairs.length === 0 ? [] : target.simulate(pairs);
  const results: RowActions<T>[] = [];
  let cursor = 0;
  for (const row of items) {
    const actions: ActionOutcome[] = [];
    for (const leaf of list) {
      const decision: Decision = decisions[cursor] ?? denied("unsupported");
      cursor += 1;
      actions.push(outcomeOf(leaf, decision));
    }
    results.push(Object.freeze({ row, actions: Object.freeze(actions) }));
  }
  return Object.freeze(results);
}
