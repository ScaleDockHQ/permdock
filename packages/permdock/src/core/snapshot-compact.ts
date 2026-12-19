import type { Condition } from "../conditions/ast.ts";
import type { Permission } from "./permission-types.ts";
import type {
  ClientBundle,
  CustomRoleRecord,
  Snapshot,
  ExpandedSnapshot,
  SnapshotAssignable,
  SnapshotGrant,
  SnapshotGrantRef,
  SnapshotGrantTerms,
  SnapshotCustom,
  SnapshotStatic,
  SnapshotTypeLevel,
  SnapshotPermissionRef,
  SnapshotTermsHead,
  SnapshotWireAssignable,
  SnapshotWireCondition,
  SnapshotWireGrant,
  SnapshotWirePermission,
  SnapshotWireTerms,
  SnapshotWireTypeLevel,
} from "./snapshot-types.ts";
import type { Membership } from "./subject.ts";

import { canonicalJson } from "./canonical-json.ts";
import { freezeDeep } from "./freeze.ts";
import { scopeList, tenantOf } from "./scopes.ts";
import { toBits } from "./snapshot-bits.ts";
import { withGrantIndex } from "./snapshot-index.ts";
import { wireMemberships } from "./snapshot-members.ts";
import { requirementPlacer, withoutRequirement } from "./snapshot-requires.ts";
import {
  bundleFor,
  expandGrants,
  isIdList,
  keyToScope,
  readHeader,
} from "./snapshot-wire.ts";

type RequiresTable = NonNullable<ExpandedSnapshot["requires"]>;

/**
 * Each distinct set of grant terms once, in order of first use, and the grants
 * as `{ permission, cond }` with runs of one permission merged. The bundle
 * form: its grants carry no membership.
 */
export function internGrants(
  grants: readonly (SnapshotWireTerms & { readonly permission: string })[],
): {
  readonly conditions: SnapshotWireTerms[];
  readonly grants: { permission: string; cond: number | number[] }[];
} {
  const indexes = new Map<string, number>();
  const conditions: SnapshotWireTerms[] = [];
  const compacted: { permission: string; cond: number | number[] }[] = [];
  for (const { permission, ...terms } of grants) {
    const key = canonicalJson(terms);
    let cond = indexes.get(key);
    if (cond === undefined) {
      cond = conditions.length;
      indexes.set(key, cond);
      conditions.push(terms);
    }
    const last = compacted.at(-1);
    if (last?.permission !== permission) {
      compacted.push({ permission, cond });
    } else if (typeof last.cond === "number") {
      last.cond = [last.cond, cond];
    } else {
      last.cond.push(cond);
    }
  }
  return { conditions, grants: compacted };
}

/** A condition with each `in` and `notIn` value passed through `at`. */
function mapInValues(
  condition: Condition,
  at: (value: unknown) => unknown,
): Condition {
  if (condition.op === "and" || condition.op === "or") {
    return {
      ...condition,
      conditions: condition.conditions.map((item) => mapInValues(item, at)),
    };
  }
  if (condition.op === "not") {
    return { ...condition, condition: mapInValues(condition.condition, at) };
  }
  if (condition.op === "in" || condition.op === "notIn") {
    // SAFETY: on the wire an `in` value may be a `{ list }` reference; expandGrants turns it back into the list.
    return { ...condition, value: at(condition.value) } as Condition;
  }
  return condition;
}

function mapTerms(
  terms: SnapshotWireTerms,
  at: (value: unknown) => unknown,
): SnapshotWireTerms {
  if (terms.where === undefined && terms.check === undefined) {
    return terms;
  }
  return {
    ...terms,
    ...(terms.where === undefined
      ? {}
      : { where: mapInValues(terms.where, at) }),
    ...(terms.check === undefined
      ? {}
      : { check: mapInValues(terms.check, at) }),
  };
}

/** Id lists used by more than one `in` value, each once, by canonical form. */
function sharedLists(terms: readonly SnapshotWireTerms[]): {
  readonly lists: (readonly string[])[];
  readonly index: ReadonlyMap<string, number>;
} {
  const counts = new Map<string, number>();
  const count = (value: unknown): unknown => {
    if (isIdList(value)) {
      const key = canonicalJson(value);
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return value;
  };
  for (const item of terms) {
    mapTerms(item, count);
  }
  const lists: (readonly string[])[] = [];
  const index = new Map<string, number>();
  for (const [key, used] of counts) {
    if (used > 1) {
      index.set(key, lists.length);
      // SAFETY: the key is the canonical JSON of a string list counted above.
      lists.push(JSON.parse(key) as string[]);
    }
  }
  return { lists, index };
}

function pushRef(
  refs: SnapshotGrantRef[],
  term: number,
  member: number | undefined,
): void {
  if (member === undefined) {
    refs.push(term);
    return;
  }
  const last = refs.at(-1);
  if (typeof last === "object" && last[0] === term) {
    const held = last[1];
    refs[refs.length - 1] = [
      term,
      typeof held === "number" ? [held, member] : [...held, member],
    ];
    return;
  }
  refs.push([term, member]);
}

/** The fields of a permission its key, `{}` and `instance` already say. */
function wirePermission(leaf: Permission): SnapshotWirePermission {
  const { key, scope, resource, action, meta, kind } = leaf;
  const split = key.lastIndexOf(".");
  const derived =
    split > 0 &&
    key.slice(0, split) === resource &&
    key.slice(split + 1) === action;
  return {
    key,
    ...(derived ? {} : { resource, action }),
    ...(scope === keyToScope(key) ? {} : { scope }),
    ...(Object.keys(meta).length === 0 ? {} : { meta }),
    ...(kind === "instance" ? {} : { kind }),
  };
}

/** Indexes as runs: `[from, to]` for three or more consecutive indexes. */
function toRanges(indexes: readonly number[]): SnapshotPermissionRef[] {
  const out: SnapshotPermissionRef[] = [];
  let at = 0;
  while (at < indexes.length) {
    const from = indexes[at] ?? 0;
    let end = at;
    while (indexes[end + 1] === (indexes[end] ?? 0) + 1) {
      end += 1;
    }
    if (end - at >= 2) {
      out.push([from, indexes[end] ?? from]);
      at = end + 1;
    } else {
      out.push(from);
      at += 1;
    }
  }
  return out;
}

function wireAssignable(entries: readonly SnapshotAssignable[] | undefined): {
  readonly permissions?: readonly SnapshotWirePermission[];
  readonly assignable?: readonly SnapshotWireAssignable[];
} {
  if (entries === undefined) {
    return {};
  }
  const table: Permission[] = [];
  const at = new Map<string, number>();
  const assignable = entries.map((entry): SnapshotWireAssignable => ({
    ...entry,
    permissions: toRanges(
      entry.permissions.map((leaf) => {
        let index = at.get(leaf.key);
        if (index === undefined) {
          index = table.length;
          at.set(leaf.key, index);
          table.push(leaf);
        }
        return index;
      }),
    ),
  }));
  return { permissions: table.map(wirePermission), assignable };
}

const HEAD_KEY_SET: ReadonlySet<string> = new Set([
  "effect",
  "role",
  "to",
  "scope",
]);

/**
 * Each distinct head once, and every terms entry as its head index, or `[head,
 * rest]` when it holds more than a head.
 */
function splitHeads(conditions: readonly SnapshotWireTerms[]): {
  readonly heads: SnapshotTermsHead[];
  readonly conditions: SnapshotWireCondition[];
} {
  const heads: SnapshotTermsHead[] = [];
  const at = new Map<string, number>();
  const entries = conditions.map((terms): SnapshotWireCondition => {
    const head: Record<string, unknown> = {};
    const rest: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(terms)) {
      if (HEAD_KEY_SET.has(key)) {
        head[key] = value;
      } else {
        rest[key] = value;
      }
    }
    const canon = canonicalJson(head);
    let index = at.get(canon);
    if (index === undefined) {
      index = heads.length;
      at.set(canon, index);
      // SAFETY: head holds only the head keys of a terms entry.
      heads.push(head as SnapshotTermsHead);
    }
    // SAFETY: rest holds the terms entry without its head keys.
    return Object.keys(rest).length === 0
      ? index
      : [index, rest as Exclude<SnapshotWireCondition, number>[1]];
  });
  return { heads, conditions: entries };
}

/** The `requires` table with keys of the same holding written once. */
function wireRequires(table: RequiresTable | undefined): Snapshot["requires"] {
  if (table === undefined) {
    return undefined;
  }
  const groups = new Map<
    string,
    { keys: string[]; held: true | readonly number[] }
  >();
  for (const [key, held] of Object.entries(table)) {
    const canon = canonicalJson(held);
    const group = groups.get(canon) ?? { keys: [], held };
    group.keys.push(key);
    groups.set(canon, group);
  }
  return [...groups.values()].map(({ keys, held }) => [keys, held] as const);
}

function wireTypeLevel(
  table: SnapshotTypeLevel | undefined,
  bundle: ClientBundle | undefined,
): SnapshotTypeLevel | SnapshotWireTypeLevel | undefined {
  if (table === undefined || bundle === undefined) {
    return table;
  }
  const granted = toBits(table.granted, bundle.keys);
  const approval =
    table.approval === undefined
      ? undefined
      : toBits(table.approval, bundle.keys);
  const endpoint =
    table.endpoint === undefined
      ? undefined
      : toBits(table.endpoint, bundle.keys);
  if (
    granted === undefined ||
    (table.approval !== undefined && approval === undefined) ||
    (table.endpoint !== undefined && endpoint === undefined)
  ) {
    return table;
  }
  return {
    bits: true,
    granted,
    ...(approval === undefined ? {} : { approval }),
    ...(endpoint === undefined ? {} : { endpoint }),
  };
}

/**
 * The wire form of an expanded snapshot. Each distinct set of grant terms is
 * written once without its membership or its `requires` ids, a grant names the
 * memberships it holds through by index, memberships share their shapes, and an
 * id list used twice is written once in `lists`, so the same subject always
 * serialises to the same bytes. `held` names the grants left to a
 * `ClientBundle`; with `bundle`, the vocabulary, scopes and key table the
 * bundle carries are left out and `bundle` names its digest.
 */
export function compactSnapshot(
  snapshot: ExpandedSnapshot,
  held?: SnapshotStatic,
  bundle?: ClientBundle,
  custom?: SnapshotCustom,
): Snapshot {
  const {
    grants,
    assignable,
    requires,
    typeLevel,
    subject,
    v: _v,
    ...rest
  } = snapshot;
  const memberships = subject.principal?.memberships ?? [];
  const memberAt = new Map<string, number>();
  for (const [at, membership] of memberships.entries()) {
    const key = canonicalJson(membership);
    if (!memberAt.has(key)) {
      memberAt.set(key, at);
    }
  }
  const stripped = grants.map(({ permission, membership, ...bare }) => {
    const member =
      membership === undefined
        ? undefined
        : memberAt.get(canonicalJson(membership));
    const terms = withoutRequirement(bare, requires, memberships);
    return {
      permission,
      member,
      terms:
        membership !== undefined && member === undefined
          ? { ...terms, membership }
          : terms,
    };
  });
  const { lists, index: listAt } = sharedLists(
    stripped.map(({ terms }) => terms),
  );
  const toRef = (value: unknown): unknown => {
    const at = isIdList(value) ? listAt.get(canonicalJson(value)) : undefined;
    return at === undefined ? value : { list: at };
  };
  const termAt = new Map<string, number>();
  const conditions: SnapshotWireTerms[] = [];
  const compacted: { permission: string; refs: SnapshotGrantRef[] }[] = [];
  for (const { permission, member, terms: unmapped } of stripped) {
    const terms = mapTerms(unmapped, toRef);
    const key = canonicalJson(terms);
    let term = termAt.get(key);
    if (term === undefined) {
      term = conditions.length;
      termAt.set(key, term);
      conditions.push(terms);
    }
    let last = compacted.at(-1);
    if (last?.permission !== permission) {
      last = { permission, refs: [] };
      compacted.push(last);
    }
    pushRef(last.refs, term, member);
  }
  const sameAsBundle = (key: "vocabulary" | "scopes"): boolean =>
    bundle?.[key] !== undefined &&
    canonicalJson(bundle[key]) === canonicalJson(rest[key]);
  const { vocabulary, scopes, ...header } = rest;
  const leftVocabulary = vocabulary !== undefined && sameAsBundle("vocabulary");
  const leftScopes = scopes !== undefined && sameAsBundle("scopes");
  const table = wireTypeLevel(typeLevel, bundle);
  const usesBundle =
    leftVocabulary || leftScopes || (table !== undefined && "bits" in table);
  const principal = subject.principal;
  const shaped =
    principal?.memberships === undefined
      ? undefined
      : wireMemberships(principal.memberships);
  const wireRequired = wireRequires(requires);
  const split = splitHeads(conditions);
  return freezeDeep({
    v: 3 as const,
    ...header,
    subject:
      principal === null || shaped === undefined
        ? subject
        : {
            ...subject,
            principal: { ...principal, memberships: shaped.memberships },
          },
    ...(shaped === undefined || shaped.shapes.length === 0
      ? {}
      : { shapes: shaped.shapes }),
    ...(vocabulary === undefined || leftVocabulary ? {} : { vocabulary }),
    ...(scopes === undefined || leftScopes ? {} : { scopes }),
    ...(table === undefined ? {} : { typeLevel: table }),
    ...(usesBundle && bundle !== undefined ? { bundle: bundle.digest } : {}),
    ...wireAssignable(assignable),
    ...(wireRequired === undefined ? {} : { requires: wireRequired }),
    heads: split.heads,
    conditions: split.conditions,
    ...(lists.length === 0 ? {} : { lists }),
    grants: compacted.map(({ permission, refs }): SnapshotWireGrant => {
      const [only] = refs;
      return [
        permission,
        refs.length === 1 && typeof only === "number" ? only : refs,
      ];
    }),
    ...(held === undefined ? {} : { static: held }),
    ...(custom === undefined ? {} : { custom }),
  });
}

function bundleGrants(
  bundle: ClientBundle,
  grants: ClientBundle["roles"][string]["grants"],
  place: (terms: SnapshotWireTerms) => SnapshotGrantTerms,
  membership: Membership | undefined,
  out: SnapshotGrant[],
): void {
  const conditions = bundle.conditions;
  const add = (permission: string, index: number): void => {
    const terms = conditions[index];
    if (terms !== undefined) {
      out.push(
        membership === undefined
          ? { permission, ...place(terms) }
          : { permission, ...place(terms), membership },
      );
    }
  };
  for (const { permission, cond } of grants) {
    if (typeof cond === "number") {
      add(permission, cond);
    } else {
      for (const index of cond) {
        add(permission, index);
      }
    }
  }
}

/**
 * The grants `static` refers to, from `bundle`. A role the bundle lacks, or
 * holds under another digest, resolves to nothing, so a stale bundle denies.
 */
function staticGrants(
  snapshot: Snapshot,
  header: Omit<ExpandedSnapshot, "grants">,
  bundle: ClientBundle | undefined,
): readonly SnapshotGrant[] {
  const held = snapshot.static;
  if (held === undefined || bundle === undefined) {
    return [];
  }
  const memberships = header.subject.principal?.memberships ?? [];
  const place = requirementPlacer(header.requires, memberships);
  const out: SnapshotGrant[] = [];
  if (held.shared !== undefined && bundle.shared?.digest === held.shared) {
    bundleGrants(bundle, bundle.shared.grants, place, undefined, out);
  }
  for (const [role, index] of held.held) {
    const entry = Object.hasOwn(bundle.roles, role)
      ? bundle.roles[role]
      : undefined;
    const expected = Object.hasOwn(held.digests, role)
      ? held.digests[role]
      : undefined;
    const membership = index === null ? undefined : memberships[index];
    if (
      entry !== undefined &&
      entry.digest === expected &&
      (index === null || membership !== undefined)
    ) {
      bundleGrants(bundle, entry.grants, place, membership, out);
    }
  }
  return out;
}

/**
 * The grants `custom` names, from the record of each tenant. A role a record
 * lacks, or holds under another digest, resolves to nothing, so a stale record
 * denies.
 */
function customGrants(
  snapshot: Snapshot,
  header: Omit<ExpandedSnapshot, "grants">,
  records: readonly CustomRoleRecord[],
): readonly SnapshotGrant[] {
  const held = snapshot.custom;
  if (held === undefined || records.length === 0) {
    return [];
  }
  const memberships = header.subject.principal?.memberships ?? [];
  const scopes = scopeList(header.scopes);
  const place = requirementPlacer(header.requires, memberships);
  const out: SnapshotGrant[] = [];
  for (const [role, index, digest] of held.held) {
    const membership = index === null ? undefined : memberships[index];
    if (index !== null && membership === undefined) {
      continue;
    }
    const tenant =
      membership === undefined ? null : (tenantOf(membership, scopes) ?? null);
    const entry = records.find((record) => record.tenant === tenant)?.roles[
      role
    ];
    if (entry === undefined || entry.digest !== digest) {
      continue;
    }
    for (const { permission, ...terms } of entry.grants) {
      out.push(
        membership === undefined
          ? { permission, ...place(terms) }
          : { permission, ...place(terms), membership },
      );
    }
  }
  return out;
}

/**
 * The flat form the evaluator reads, from a validated wire `Snapshot`. A
 * snapshot built with `omitStatic` needs the `bundle` its server generated;
 * grants it refers to are appended after the inline ones.
 */
export function expandSnapshot(
  snapshot: Snapshot,
  options: {
    readonly bundle?: ClientBundle | undefined;
    readonly customRoles?: readonly CustomRoleRecord[] | undefined;
  } = {},
): ExpandedSnapshot {
  const bundle = bundleFor(snapshot, options.bundle);
  if (bundle === "stale") {
    return freezeDeep({ ...readHeader(snapshot, undefined), grants: [] });
  }
  const header = readHeader(snapshot, bundle);
  const inline = expandGrants(snapshot).grants;
  const held = [
    ...staticGrants(snapshot, header, bundle),
    ...customGrants(snapshot, header, options.customRoles ?? []),
  ];
  return freezeDeep(
    withGrantIndex({
      ...header,
      grants: held.length === 0 ? inline : [...inline, ...held],
    }),
  );
}

/**
 * Every grant of a wire snapshot with its full terms and membership, for tests
 * and debugging. A snapshot built with `omitStatic` needs its `bundle`.
 */
export function readSnapshot(
  snapshot: Snapshot,
  options: {
    readonly bundle?: ClientBundle | undefined;
    readonly customRoles?: readonly CustomRoleRecord[] | undefined;
  } = {},
): ExpandedSnapshot {
  return expandSnapshot(snapshot, options);
}
