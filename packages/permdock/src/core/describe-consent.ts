import type { InstanceHandle } from "./internals.ts";
import type { OperationRisk } from "./operation-risks.ts";
import type { Operation, OperationEffect } from "./operations.ts";
import type { Permission } from "./permission-types.ts";
import type { Delegation } from "./subject.ts";

import { compact, isRecord } from "./compact.ts";
import { coveredByDelegation } from "./delegation.ts";
import { freezeDeep } from "./freeze.ts";
import { internalsOf } from "./internals.ts";
import { expandOAuthScopes } from "./oauth-scopes.ts";
import { annotationsFor } from "./permission-leaf.ts";
import { getResource, listPermissions } from "./permission-registry.ts";

/** An operation that runs on a permission the delegation covers. */
export type ConsentOperation = {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly risk?: OperationRisk;
  readonly effects?: readonly OperationEffect[];
  readonly reversible?: boolean;
};

export type ConsentEntry = {
  readonly permission: Permission;
  /** `meta.title`, else the action name. */
  readonly title: string;
  readonly description?: string;
  readonly readOnly: boolean;
  readonly destructive: boolean;
  /**
   * The instances the delegation is narrowed to; absent when it covers every
   * instance.
   */
  readonly ids?: readonly string[];
  /** From `options.operations`, in map order; empty without it. */
  readonly operations: readonly ConsentOperation[];
};

export type ConsentGroup = {
  readonly resource: string;
  /** The resource's `meta.title`, else its name. */
  readonly title: string;
  readonly description?: string;
  readonly entries: readonly ConsentEntry[];
};

export type ConsentDescription = {
  /** One group per resource, in definition order. */
  readonly groups: readonly ConsentGroup[];
  /**
   * Each scope, and the `type` of each authorization detail or GNAP access
   * entry, that reaches no permission. A consent screen shows nothing for them,
   * so it can refuse the request or say so.
   */
  readonly unknown: readonly string[];
};

export type DescribeConsentOptions = {
  /** The operations to list under the permission each runs on. */
  readonly operations?: Readonly<Record<string, Operation>>;
};

const NOTHING: ConsentDescription = freezeDeep({ groups: [], unknown: [] });

type Entry = Readonly<Record<string, unknown>>;

function list(value: unknown): readonly unknown[] | undefined {
  return Array.isArray(value) ? value : undefined;
}

function typed(item: unknown): item is Entry & { readonly type: string } {
  return isRecord(item) && typeof item["type"] === "string";
}

/**
 * The fields of `delegation` that are lists, each without the items no check
 * could read: the delegation of a consent screen comes from a client request.
 */
function readable(delegation: unknown): Delegation {
  if (!isRecord(delegation)) {
    return {};
  }
  return compact({
    scopes: list(delegation["scopes"])?.filter(
      (item) => typeof item === "string",
    ),
    authorizationDetails: list(delegation["authorizationDetails"])?.filter(
      typed,
    ),
    access: list(delegation["access"])?.filter(
      (item) => typeof item === "string" || typed(item),
    ),
  });
}

function identifiers(delegation: Delegation): readonly string[] {
  const ids = new Set<string>();
  for (const entry of [
    ...(delegation.authorizationDetails ?? []),
    ...(delegation.access ?? []),
  ]) {
    const identifier =
      typeof entry === "string" ? undefined : entry["identifier"];
    if (typeof identifier === "string") {
      ids.add(identifier);
    }
  }
  return [...ids];
}

function operationsOf(
  operations: unknown,
): ReadonlyMap<string, readonly ConsentOperation[]> {
  const byKey = new Map<string, ConsentOperation[]>();
  if (!isRecord(operations) || Array.isArray(operations)) {
    return byKey;
  }
  for (const name of Object.keys(operations)) {
    const operation = operations[name];
    const permission = isRecord(operation)
      ? operation["permission"]
      : undefined;
    const key = isRecord(permission) ? permission["key"] : undefined;
    if (!isRecord(operation) || typeof key !== "string") {
      continue;
    }
    // SAFETY: defineOperations validated meta; a hand-built entry shows what it carries.
    const meta = (
      isRecord(operation["meta"]) ? operation["meta"] : {}
    ) as Operation["meta"];
    const onKey = byKey.get(key) ?? [];
    onKey.push(
      compact({
        name,
        title: meta.title,
        description: meta.description,
        risk: meta.risk,
        effects: meta.effects,
        reversible: meta.reversible,
      }),
    );
    byKey.set(key, onKey);
  }
  return byKey;
}

/**
 * What a delegation lets a client do, for a consent screen: the permissions its
 * OAuth `scopes`, RFC 9396 `authorizationDetails` and GNAP `access` cover,
 * grouped by resource with the titles and descriptions of their meta. Coverage
 * is what `decide` applies, coarse `oauthScopes` included, so a
 * `meta.interactiveOnly` permission is never listed. It describes the request,
 * not what the principal holds: a delegation only narrows. An instance built
 * from a snapshot describes nothing.
 */
export function describeConsent(
  permdock: InstanceHandle,
  delegation: Delegation,
  options: DescribeConsentOptions = {},
): ConsentDescription {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return NOTHING;
  }
  const { policy } = internals;
  const asked = readable(delegation);
  const expanded = expandOAuthScopes(policy, asked) ?? asked;
  const ids = identifiers(expanded);
  const operations = operationsOf(options.operations);
  const groups = new Map<string, ConsentEntry[]>();
  const reaches = (one: Delegation, id?: string): boolean =>
    listPermissions(policy.permissions).some(
      (leaf) =>
        leaf.meta.interactiveOnly !== true &&
        coveredByDelegation(leaf, one, id, true) === undefined,
    );
  for (const leaf of listPermissions(policy.permissions)) {
    if (leaf.meta.interactiveOnly === true) {
      continue;
    }
    const every =
      coveredByDelegation(leaf, expanded, undefined, true) === undefined;
    const named = every
      ? []
      : ids.filter(
          (id) => coveredByDelegation(leaf, expanded, id, true) === undefined,
        );
    if (!every && named.length === 0) {
      continue;
    }
    const annotations = annotationsFor(leaf);
    const entries = groups.get(leaf.resource) ?? [];
    entries.push(
      compact({
        permission: leaf,
        title: leaf.meta.title ?? leaf.action,
        description: leaf.meta.description,
        readOnly: annotations.readOnlyHint,
        destructive:
          !annotations.readOnlyHint && leaf.meta.destructive === true,
        ids: every ? undefined : named,
        operations: operations.get(leaf.key) ?? [],
      }),
    );
    groups.set(leaf.resource, entries);
  }
  const unknown = new Set<string>();
  for (const scope of asked.scopes ?? []) {
    if (!reaches(expandOAuthScopes(policy, { scopes: [scope] }) ?? {})) {
      unknown.add(scope);
    }
  }
  for (const detail of asked.authorizationDetails ?? []) {
    const id: unknown = detail["identifier"];
    if (
      !reaches(
        { authorizationDetails: [detail] },
        typeof id === "string" ? id : undefined,
      )
    ) {
      unknown.add(detail.type);
    }
  }
  for (const entry of asked.access ?? []) {
    const id: unknown =
      typeof entry === "string" ? undefined : entry["identifier"];
    if (
      !reaches({ access: [entry] }, typeof id === "string" ? id : undefined)
    ) {
      // SAFETY: readable() kept strings and records with a string `type` only.
      unknown.add(
        typeof entry === "string" ? entry : (entry["type"] as string),
      );
    }
  }
  return freezeDeep({
    groups: [...groups].map(([resource, entries]) => {
      const meta = getResource(policy.permissions, resource)?.meta;
      return compact({
        resource,
        title: meta?.title ?? resource,
        description: meta?.description,
        entries,
      });
    }),
    unknown: [...unknown],
  });
}
