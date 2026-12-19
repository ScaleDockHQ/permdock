import type { Permission } from "./permission-types.ts";
import type {
  ClientBundle,
  ExpandedSnapshot,
  Snapshot,
  SnapshotAssignable,
  SnapshotGrant,
  SnapshotTypeLevel,
  SnapshotWireTerms,
} from "./snapshot-types.ts";
import type { Membership } from "./subject.ts";

import { isRecord } from "./compact.ts";
import { fromBits } from "./snapshot-bits.ts";
import { readMemberships } from "./snapshot-members.ts";
import { requirementPlacer } from "./snapshot-requires.ts";

type RequiresTable = NonNullable<ExpandedSnapshot["requires"]>;

export function isIdList(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.length > 1 &&
    value.every((item) => typeof item === "string")
  );
}

/** A permission's default scope: its key with each `.` as `:`. */
export function keyToScope(key: string): string {
  return key.replaceAll(".", ":");
}

const FULL_PERMISSION = [
  "scope",
  "resource",
  "action",
  "meta",
  "kind",
] as const;

/** A wire permission with the fields `wirePermission` left out put back. */
function readPermission(value: unknown): Permission {
  if (!isRecord(value) || typeof value["key"] !== "string") {
    throw bad("permissions must be a list of objects with a key");
  }
  const key = value["key"];
  if (FULL_PERMISSION.every((field) => value[field] !== undefined)) {
    // SAFETY: every field is present; a leaf passed in whole keeps its identity.
    return value as unknown as Permission;
  }
  const split = key.lastIndexOf(".");
  const resource =
    value["resource"] ?? (split > 0 ? key.slice(0, split) : undefined);
  const action =
    value["action"] ?? (split > 0 ? key.slice(split + 1) : undefined);
  if (typeof resource !== "string" || typeof action !== "string") {
    throw bad(`permission '${key}' needs a resource and an action`);
  }
  const scope = value["scope"] ?? keyToScope(key);
  const meta = value["meta"] ?? {};
  const kind = value["kind"] ?? "instance";
  if (
    typeof scope !== "string" ||
    !isRecord(meta) ||
    (kind !== "instance" && kind !== "collection")
  ) {
    throw bad(`permission '${key}' has a malformed scope, meta or kind`);
  }
  // SAFETY: meta is an object; its fields are action metadata the policy wrote.
  return {
    key,
    scope,
    resource,
    action,
    meta: meta as Permission["meta"],
    kind,
  };
}

function bad(detail: string): Error {
  return new Error(`PermDock: snapshot ${detail}`);
}

function indexInto<T>(list: readonly T[], value: unknown): T | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 0
    ? list[value]
    : undefined;
}

/** The memberships of a wire document, with `[shape, id]` entries resolved. */
function membershipsOf(
  record: Readonly<Record<string, unknown>>,
): readonly Membership[] {
  const subject = record["subject"];
  const principal = isRecord(subject) ? subject["principal"] : undefined;
  return readMemberships(
    isRecord(principal) ? principal["memberships"] : undefined,
    record["shapes"],
  );
}

/**
 * The `requires` table of a wire document in the flat form. Throws on an entry
 * that is not `[keys, true | membership indexes]`.
 */
function requiresOf(
  record: Readonly<Record<string, unknown>>,
  count: number,
): RequiresTable | undefined {
  const wire = record["requires"];
  if (wire === undefined) {
    return undefined;
  }
  if (!Array.isArray(wire)) {
    throw bad("requires must be a list");
  }
  const table: Record<string, true | readonly number[]> = {};
  const entries: readonly unknown[] = wire;
  for (const entry of entries) {
    const pair: readonly unknown[] = Array.isArray(entry) ? entry : [];
    const keys = pair[0];
    const held = pair[1];
    const indexes =
      held === true || isIndexList(held, count) ? held : undefined;
    if (!isStringList(keys) || indexes === undefined) {
      throw bad("requires entries must be [keys, true or membership indexes]");
    }
    for (const key of keys) {
      table[key] = indexes;
    }
  }
  return table;
}

function isStringList(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.every((item: unknown) => typeof item === "string")
  );
}

function isIndexList(
  value: unknown,
  count: number,
): value is readonly number[] {
  return (
    Array.isArray(value) &&
    value.every(
      (at: unknown) =>
        typeof at === "number" && Number.isInteger(at) && at >= 0 && at < count,
    )
  );
}

/** A wire condition with each `{ list }` reference replaced by its list. */
function listsIn(condition: unknown, lists: readonly unknown[]): unknown {
  if (!isRecord(condition)) {
    return condition;
  }
  const op = condition["op"];
  if ((op === "and" || op === "or") && Array.isArray(condition["conditions"])) {
    return {
      ...condition,
      conditions: condition["conditions"].map((item: unknown) =>
        listsIn(item, lists),
      ),
    };
  }
  if (op === "not") {
    return { ...condition, condition: listsIn(condition["condition"], lists) };
  }
  const value = condition["value"];
  if ((op === "in" || op === "notIn") && isRecord(value) && "list" in value) {
    const list = indexInto(lists, value["list"]);
    if (!isIdList(list)) {
      throw bad("has an in value that is not an index into lists");
    }
    return { ...condition, value: list };
  }
  return condition;
}

function termsWithLists(
  terms: Readonly<Record<string, unknown>>,
  lists: readonly unknown[],
): Readonly<Record<string, unknown>> {
  if (lists.length === 0) {
    return terms;
  }
  return {
    ...terms,
    ...(terms["where"] === undefined
      ? {}
      : { where: listsIn(terms["where"], lists) }),
    ...(terms["check"] === undefined
      ? {}
      : { check: listsIn(terms["check"], lists) }),
  };
}

/** Terms with their lists resolved and their requirement placed. */
function readTerms(
  terms: Readonly<Record<string, unknown>>,
  lists: readonly unknown[],
  place: (terms: SnapshotWireTerms) => Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  // SAFETY: a condition entry holds the terms of a grant; the other fields are not validated here.
  return place(termsWithLists(terms, lists) as SnapshotWireTerms);
}

/**
 * The terms of each `conditions` entry: its head with the rest of its terms.
 * Throws on an entry that is neither a `heads` index nor `[head, rest]`.
 */
function withHeads(
  conditions: unknown,
  heads: readonly Readonly<Record<string, unknown>>[],
): readonly Readonly<Record<string, unknown>>[] {
  if (!Array.isArray(conditions)) {
    throw bad("conditions must be a list");
  }
  return conditions.map((entry: unknown) => {
    const pair: readonly unknown[] = Array.isArray(entry) ? entry : [entry];
    const head = indexInto(heads, pair[0]);
    const rest = pair[1] ?? {};
    if (head === undefined || pair.length > 2 || !isRecord(rest)) {
      throw bad(
        "conditions must hold a heads index or [head, terms] per entry",
      );
    }
    return inTermOrder({ ...head, ...rest });
  });
}

/**
 * The order `snapshotGrant` writes terms in, so a grant read back from a head
 * and its rest serialises as it did before it was split.
 */
const TERM_ORDER = [
  "effect",
  "role",
  "to",
  "where",
  "check",
  "approval",
  "scope",
  "membership",
  "requires",
  "portable",
  "clock",
  "fields",
  "validity",
  "name",
  "meta",
  "obligations",
] as const;

function inTermOrder(
  terms: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  for (const key of TERM_ORDER) {
    if (Object.hasOwn(terms, key)) {
      out[key] = terms[key];
    }
  }
  for (const [key, value] of Object.entries(terms)) {
    if (!Object.hasOwn(out, key)) {
      out[key] = value;
    }
  }
  return out;
}

/**
 * The grants of a wire document as the `Snapshot` model holds them. Throws on a
 * `conditions` that is not a list of objects, a reference that is not an index
 * into `conditions`, `lists` or the memberships, so a malformed document never
 * reads as a narrower grant.
 */
export function expandGrants(record: Readonly<Record<string, unknown>>): {
  readonly grants: readonly SnapshotGrant[];
} {
  const heads = record["heads"];
  const grants = record["grants"];
  const lists = record["lists"] ?? [];
  if (!Array.isArray(heads) || !heads.every(isRecord)) {
    throw bad("heads must be a list of objects");
  }
  const conditions = withHeads(record["conditions"], heads);
  if (!Array.isArray(grants)) {
    throw bad("grants must be a list");
  }
  if (!Array.isArray(lists) || !lists.every(isIdList)) {
    throw bad("lists must be a list of id lists");
  }
  const memberships = membershipsOf(record);
  const table = requiresOf(record, memberships.length);
  const place = requirementPlacer(table, memberships);
  const resolved = conditions.map((terms) => readTerms(terms, lists, place));
  return {
    grants: grants.flatMap((grant: unknown): SnapshotGrant[] => {
      if (
        !Array.isArray(grant) ||
        grant.length !== 2 ||
        typeof grant[0] !== "string"
      ) {
        throw bad("grant must be [permission, cond]");
      }
      const permission: string = grant[0];
      const cond: unknown = grant[1];
      const refs: unknown[] = Array.isArray(cond) ? cond : [cond];
      if (refs.length === 0) {
        throw bad(`grant '${permission}' has an empty cond list`);
      }
      return refs.flatMap((ref): SnapshotGrant[] => {
        const pair: readonly unknown[] = Array.isArray(ref) ? ref : [ref];
        const term = pair[0];
        const held = pair[1];
        const terms = indexInto(resolved, term);
        if (terms === undefined) {
          throw bad(
            `grant '${permission}' has a cond that is not an index into conditions`,
          );
        }
        if (held === undefined) {
          // SAFETY: a condition entry holds the terms of a grant; the other fields are not validated here.
          return [{ permission, ...terms } as SnapshotGrant];
        }
        const at: unknown[] = Array.isArray(held) ? held : [held];
        return at.map((index): SnapshotGrant => {
          const membership = indexInto(memberships, index);
          if (!isRecord(membership)) {
            throw bad(
              `grant '${permission}' has a membership that is not an index into subject.principal.memberships`,
            );
          }
          // SAFETY: as above; the membership is an entry of the principal's list.
          return { permission, ...terms, membership } as SnapshotGrant;
        });
      });
    }),
  };
}

/** `assignable` with each permission index resolved against `permissions`. */
function expandAssignable(
  snapshot: Snapshot,
): readonly SnapshotAssignable[] | undefined {
  if (snapshot.assignable === undefined) {
    return undefined;
  }
  const table = (snapshot.permissions ?? []).map(readPermission);
  const leafAt = (index: unknown): Permission => {
    const leaf = indexInto(table, index);
    if (leaf === undefined) {
      throw bad(
        "assignable has a permission that is not an index into permissions",
      );
    }
    return leaf;
  };
  return snapshot.assignable.map((entry): SnapshotAssignable => ({
    ...entry,
    permissions: entry.permissions.flatMap((ref): Permission[] => {
      if (!Array.isArray(ref)) {
        return [leafAt(ref)];
      }
      const [from, to] = ref;
      if (
        ref.length !== 2 ||
        typeof from !== "number" ||
        typeof to !== "number" ||
        to < from
      ) {
        throw bad("assignable has a permission range that is not [from, to]");
      }
      return Array.from({ length: to - from + 1 }, (_, at) =>
        leafAt(from + at),
      );
    }),
  }));
}

/**
 * The bundle a snapshot's left-out data comes from, or `stale` when the
 * snapshot names a bundle digest and `bundle` is absent or another. A stale
 * read resolves nothing, so a mismatched bundle never supplies the scopes or
 * key table a grant is checked against.
 */
export function bundleFor(
  snapshot: Snapshot,
  bundle: ClientBundle | undefined,
): ClientBundle | "stale" | undefined {
  if (snapshot.bundle === undefined) {
    return bundle;
  }
  return bundle?.digest === snapshot.bundle ? bundle : "stale";
}

function readTypeLevel(
  table: Snapshot["typeLevel"],
  bundle: ClientBundle | undefined,
): SnapshotTypeLevel | undefined {
  if (table === undefined || !("bits" in table)) {
    return table;
  }
  if (bundle === undefined) {
    return undefined;
  }
  return {
    granted: fromBits(table.granted, bundle.keys),
    ...(table.approval === undefined
      ? {}
      : { approval: fromBits(table.approval, bundle.keys) }),
    ...(table.endpoint === undefined
      ? {}
      : { endpoint: fromBits(table.endpoint, bundle.keys) }),
  };
}

export function readHeader(
  snapshot: Snapshot,
  bundle: ClientBundle | undefined,
): Omit<ExpandedSnapshot, "grants"> {
  const {
    heads: _heads,
    conditions: _conditions,
    lists: _lists,
    grants: _grants,
    static: _static,
    custom: _custom,
    permissions: _permissions,
    assignable: _assignable,
    shapes: _shapes,
    requires: _requires,
    bundle: _bundle,
    typeLevel: wireTable,
    subject,
    ...rest
  } = snapshot;
  const memberships = membershipsOf(snapshot);
  const requires = requiresOf(snapshot, memberships.length);
  const vocabulary = rest.vocabulary ?? bundle?.vocabulary;
  const scopes = rest.scopes ?? bundle?.scopes;
  const assignable = expandAssignable(snapshot);
  const typeLevel = readTypeLevel(wireTable, bundle);
  const principal = subject.principal;
  return {
    ...rest,
    v: 3,
    subject:
      principal?.memberships === undefined
        ? {
            ...subject,
            // SAFETY: a principal without memberships has the flat shape.
            principal: principal as ExpandedSnapshot["subject"]["principal"],
          }
        : { ...subject, principal: { ...principal, memberships } },
    ...(vocabulary === undefined ? {} : { vocabulary }),
    ...(scopes === undefined ? {} : { scopes }),
    ...(assignable === undefined ? {} : { assignable }),
    ...(typeLevel === undefined ? {} : { typeLevel }),
    ...(requires === undefined ? {} : { requires }),
  };
}

/**
 * Checks every index of a wire snapshot's header without its bundle, for
 * `parseSnapshot`: memberships, `requires` and `assignable`.
 */
export function checkHeader(snapshot: Snapshot): void {
  const memberships = membershipsOf(snapshot);
  requiresOf(snapshot, memberships.length);
  expandAssignable(snapshot);
}

/**
 * Everything of a wire snapshot but its grants, in the flat form: the
 * vocabulary, scopes and key table from `bundle` when the snapshot left them to
 * it.
 */
export function snapshotHeader(
  snapshot: Snapshot,
  options: { readonly bundle?: ClientBundle | undefined } = {},
): Omit<ExpandedSnapshot, "grants"> {
  const bundle = bundleFor(snapshot, options.bundle);
  return readHeader(snapshot, bundle === "stale" ? undefined : bundle);
}
