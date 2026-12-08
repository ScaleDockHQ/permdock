import type { Delegation } from "./subject.ts";

import { canonicalJson } from "./canonical-json.ts";
import { compact, isRecord } from "./compact.ts";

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
