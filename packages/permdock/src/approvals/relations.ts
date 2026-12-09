import type { RelatedCondition } from "../conditions/ast.ts";
import type { Approver, ManagerApprover } from "../core/approvers.ts";
import type { RelationGrantee } from "../core/grantee.ts";
import type { RelationHolder, RelationSource } from "../core/interfaces.ts";
import type { PermissionTree, ResourceNode } from "../core/permission-types.ts";
import type { RelationCache, RelationReader } from "../core/relations.ts";
import type { Subject } from "../core/subject.ts";
import type { Instant } from "../core/time.ts";
import type { ApprovalRequest } from "./types.ts";

import { approverLeaves, approverManagerKey } from "../core/approvers.ts";
import { getRegistry } from "../core/permission-registry.ts";
import { resolveRelated } from "../core/relation-walk.ts";
import { pendingRelations, relationReader } from "../core/relations.ts";
import { dateAt } from "../core/time.ts";
import { approverExcludeKey, approverRelationKey } from "./types.ts";

export type ApproverRelationsOptions = {
  /**
   * The object graph relation approvers are read from; without it they match
   * nobody.
   */
  readonly relations?: RelationSource;
  /**
   * The permission tree the policy declares; needed to follow `through` links
   * and `includes`.
   */
  readonly permissions?: PermissionTree;
  /** The clock relation expiry is read at; defaults to the current time. */
  readonly now?: Instant;
};

const DEFAULT_PARENT_DEPTH = 16;

/**
 * Every approver a request names: `by`, each stage and its escalation, and
 * `escalation.to`, inside `anyOf` groups too.
 */
export function requestApprovers(
  approvers: NonNullable<ApprovalRequest["approvers"]>,
): readonly Approver[] {
  return [
    ...approverLeaves(approvers.by),
    ...(approvers.stages ?? []).flatMap((stage) =>
      approverLeaves(stage.by).concat(approverLeaves(stage.escalation?.to)),
    ),
    ...approverLeaves(approvers.escalation?.to),
  ];
}

/** Reads until nothing is in flight: each round loads one more layer of facts. */
async function settled<T>(
  read: () => T,
  unread: (value: T) => boolean,
  cache: RelationCache,
): Promise<T> {
  for (;;) {
    const value = read();
    if (!unread(value)) {
      return value;
    }
    const pending = pendingRelations(cache);
    if (pending.length === 0) {
      return value;
    }
    // oxlint-disable-next-line no-await-in-loop -- each round's reads depend on the facts the previous round loaded
    await Promise.all(pending);
  }
}

/**
 * The id of `item.resource` the walk starts from, after following `through`
 * links.
 */
async function startOf(
  item: RelationGrantee,
  resource: string,
  id: string,
  reader: RelationReader,
  cache: RelationCache,
  registry: ReadonlyMap<string, ResourceNode>,
): Promise<string | undefined> {
  if (!Array.isArray(item.through)) {
    return resource === item.resource ? id : undefined;
  }
  let current = resource;
  let at = id;
  // SAFETY: Array.isArray does not narrow a readonly array; through is a link list here.
  for (const link of item.through as readonly string[]) {
    const node = registry.get(current);
    const target =
      node !== undefined && Object.hasOwn(node.links, link)
        ? node.links[link]
        : undefined;
    if (target === undefined) {
      return undefined;
    }
    const query = { resource: current, id: at, depth: 1, through: link };
    // oxlint-disable-next-line no-await-in-loop -- each link starts from the instance the previous one reached
    const chain = await settled(
      () => reader.chain(query),
      (value) => value === "pending",
      cache,
    );
    const next =
      chain === "pending" || chain === "failed"
        ? undefined
        : chain.ancestors[0]?.id;
    if (next === undefined) {
      return undefined;
    }
    current = target.resource;
    at = next;
  }
  return current === item.resource ? at : undefined;
}

function depthOf(item: RelationGrantee): number {
  if (item.through === "parent") {
    return item.depth ?? DEFAULT_PARENT_DEPTH;
  }
  return item.depth ?? 0;
}

function inPeriod(holder: RelationHolder, now: number): boolean {
  return (
    (holder.startsAt === undefined || holder.startsAt <= now) &&
    (holder.expiresAt === undefined || now < holder.expiresAt)
  );
}

/**
 * Whether `approver` holds `manager` on the requester's `user` record, or on a
 * manager's within `levels` steps. Group holders and a read that fails count as
 * nobody.
 */
async function managesWithin(
  source: RelationSource,
  requester: string,
  approver: string,
  levels: number,
  now: number,
): Promise<boolean> {
  const seen = new Set([requester]);
  let frontier = [requester];
  for (let level = 0; level < levels && frontier.length > 0; level += 1) {
    let lists: readonly (readonly RelationHolder[])[];
    try {
      // oxlint-disable-next-line no-await-in-loop -- each level starts from the managers the previous one found
      lists = await Promise.all(
        frontier.map((id) =>
          Promise.resolve(
            source.related({ resource: "user", id, relation: "manager" }),
          ),
        ),
      );
    } catch {
      return false;
    }
    const next: string[] = [];
    for (const holder of lists.flat()) {
      if (!("principal" in holder) || !inPeriod(holder, now)) {
        continue;
      }
      const id = holder.principal.id;
      if (id === approver) {
        return true;
      }
      if (!seen.has(id)) {
        seen.add(id);
        next.push(id);
      }
    }
    frontier = next;
  }
  return false;
}

/**
 * The `approverManagerKey`s of the `manager()` items in `items` that `approver`
 * satisfies for `requester`. A requester never manages themselves into
 * approving their own request.
 */
export async function managerKeys(
  items: readonly Approver[],
  requester: string,
  approver: string,
  options: Pick<ApproverRelationsOptions, "relations" | "now">,
): Promise<readonly string[]> {
  const source = options.relations;
  if (source === undefined || requester === approver) {
    return [];
  }
  const managers = new Map<string, ManagerApprover>();
  for (const item of items) {
    if (item.kind === "manager") {
      managers.set(approverManagerKey(item), item);
    }
  }
  const now = dateAt(options.now).getTime() / 1000;
  const entries = [...managers];
  const verdicts = await Promise.all(
    entries.map(([, item]) =>
      managesWithin(source, requester, approver, item.levels ?? 1, now),
    ),
  );
  return entries.flatMap(([key], index) =>
    verdicts[index] === true ? [key] : [],
  );
}

/** The `manager()` approvers of `request` that `subject` satisfies. */
function managerFacts(
  request: ApprovalRequest,
  subject: Subject,
  options: ApproverRelationsOptions,
): Promise<readonly string[]> | readonly string[] {
  const approvers = request.approvers;
  const requester = request.subject.principal?.id;
  if (
    approvers === undefined ||
    requester === undefined ||
    subject.principal === null
  ) {
    return [];
  }
  return managerKeys(
    requestApprovers(approvers),
    requester,
    subject.principal.id,
    options,
  );
}

/**
 * The relation and `manager()` approvers of `request` that `subject` holds,
 * keyed by `approverRelationKey` and `approverManagerKey`, for
 * `ApprovalVerdict.relations`. Relation reads go through `relations` by the
 * request's resource id, manager reads by the requester's principal id; a
 * request without an id, a missing source or a read that fails holds nothing.
 */
export async function approverRelations(
  request: ApprovalRequest,
  subject: Subject,
  options: ApproverRelationsOptions,
): Promise<readonly string[]> {
  const [onRow, managers] = await Promise.all([
    rowRelations(request, subject, options),
    managerFacts(request, subject, options),
  ]);
  return [...onRow, ...managers];
}

async function rowRelations(
  request: ApprovalRequest,
  subject: Subject,
  options: ApproverRelationsOptions,
): Promise<readonly string[]> {
  const approvers = request.approvers;
  const id = request.resource.id;
  if (
    approvers === undefined ||
    id === undefined ||
    options.relations === undefined ||
    options.permissions === undefined ||
    subject.principal === null
  ) {
    return [];
  }
  const items = new Map<string, RelationGrantee>();
  for (const item of requestApprovers(approvers)) {
    if (item.kind === "relation") {
      items.set(approverRelationKey(item), item);
    }
  }
  const excludes = new Map<string, RelationGrantee>();
  for (const item of approvers.excludes ?? []) {
    excludes.set(approverExcludeKey(item), item);
  }
  if (items.size === 0 && excludes.size === 0) {
    return [];
  }
  const registry = getRegistry(options.permissions);
  const cache: RelationCache = new Map();
  const reader = relationReader(options.relations, cache, registry);
  const now = dateAt(options.now).getTime() / 1000;
  // true when held, false when read and not held, undefined when unreadable.
  const holdsOrUnread = async (
    item: RelationGrantee,
  ): Promise<boolean | undefined> => {
    const start = await startOf(
      item,
      request.resource.type,
      id,
      reader,
      cache,
      registry,
    );
    if (start === undefined) {
      return undefined;
    }
    const condition: RelatedCondition = {
      op: "related",
      resource: item.resource,
      relation: item.relation,
      field: "id",
      depth: depthOf(item),
    };
    const verdict = await settled(
      () => resolveRelated(condition, { id: start }, subject, now, reader),
      (value) => value === "relation-unavailable",
      cache,
    );
    return typeof verdict === "boolean" ? verdict : undefined;
  };
  const entries = [...items];
  const cleared = [...excludes];
  const [verdicts, clearance] = await Promise.all([
    Promise.all(entries.map(([, item]) => holdsOrUnread(item))),
    // A failed read throws out of the walk: it clears nobody.
    Promise.all(
      cleared.map(([, item]) =>
        holdsOrUnread(item).catch((): undefined => undefined),
      ),
    ),
  ]);
  return [
    ...entries.flatMap(([key], index) =>
      verdicts[index] === true ? [key] : [],
    ),
    ...cleared.flatMap(([key], index) =>
      clearance[index] === false ? [key] : [],
    ),
  ];
}
