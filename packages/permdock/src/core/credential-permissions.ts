import type { InstanceHandle, InstanceInternals } from "./internals.ts";
import type { Permission } from "./permission-types.ts";
import type { Role } from "./vocabulary.ts";

import { compact, isRecord } from "./compact.ts";
import {
  customRoleOf,
  isGlobalCustomRole,
  roleAllowKeys,
} from "./custom-roles.ts";
import { coveredByDelegation } from "./delegation.ts";
import { freezeDeep } from "./freeze.ts";
import { isGlobalPermission } from "./granted-permissions.ts";
import { internalsOf } from "./internals.ts";
import { annotationsFor } from "./permission-leaf.ts";
import { listPermissions } from "./permission-registry.ts";

/**
 * What to put on a key: a preset (`read`: the read-only permissions; `write`:
 * every permission), the permissions a role allows, the permissions a key
 * pattern matches, or a list.
 */
export type CredentialPermissionPick =
  | { readonly preset: "read" | "write" }
  | { readonly role: string | Role }
  /**
   * `*` stands for one segment of a key, or as the last segment for the rest:
   * `invoice.*`, `*.read`.
   */
  | { readonly pattern: string }
  | { readonly permissions: readonly Permission[] };

export type CredentialPermissionsOptions = {
  /** The tenant the key is for. Default the creator's active tenant. */
  readonly tenant?: string;
  /**
   * `service` holds the pick to the creator's `assignablePermissions`, as
   * `decideCredential` does for a service key. Default `user`.
   */
  readonly kind?: "user" | "service";
};

export type CredentialPermissions = {
  /** What the creator may put on the key, in definition order. */
  readonly permissions: readonly Permission[];
  /** What the pick names and the key may not carry, in definition order. */
  readonly refused: readonly CredentialPermissionRefusal[];
};

export type CredentialPermissionRefusal = {
  readonly permission: Permission;
  /**
   * `interactive-only`: `meta.interactiveOnly`, which no key may carry.
   * `global`: only global roles allow it. `not-held`: outside what the creator
   * may put on this key.
   */
  readonly cause: "interactive-only" | "global" | "not-held";
};

const MAX_PATTERN = 256;

const NOTHING: CredentialPermissions = freezeDeep({
  permissions: [],
  refused: [],
});

function matches(pattern: readonly string[], key: string): boolean {
  const segments = key.split(".");
  const rest = pattern.at(-1) === "*" && pattern.length > 1;
  if (
    rest ? segments.length < pattern.length : segments.length !== pattern.length
  ) {
    return false;
  }
  return pattern.every(
    (segment, index) => segment === "*" || segment === segments[index],
  );
}

function roleKeys(
  internals: InstanceInternals,
  name: string,
  tenant: string | undefined,
): ReadonlySet<string> {
  const keys = new Set(roleAllowKeys(internals.policy, name));
  for (const { grant, role } of internals.customGrants) {
    if (
      role.name === name &&
      grant.effect === "allow" &&
      !isGlobalCustomRole(role) &&
      tenant !== undefined &&
      customRoleOf(role, tenant)
    ) {
      keys.add(grant.permission.key);
    }
  }
  return keys;
}

type Names = (leaf: Permission) => boolean;

const nothing: Names = () => false;
const everything: Names = () => true;
const readOnly: Names = (leaf) => annotationsFor(leaf).readOnlyHint === true;

/** The leaves `pick` names; a pick this function does not know names none. */
function picks(
  internals: InstanceInternals,
  pick: unknown,
  tenant: string | undefined,
): Names {
  if (!isRecord(pick)) {
    return nothing;
  }
  if (pick["preset"] === "write") {
    return everything;
  }
  if (pick["preset"] === "read") {
    return readOnly;
  }
  const role: unknown = pick["role"];
  const name =
    typeof role === "string" ? role : isRecord(role) ? role["key"] : undefined;
  if (typeof name === "string") {
    const keys = roleKeys(internals, name, tenant);
    return (leaf) => keys.has(leaf.key);
  }
  const pattern: unknown = pick["pattern"];
  if (pattern === "*") {
    return everything;
  }
  if (typeof pattern === "string" && pattern.length <= MAX_PATTERN) {
    const segments = pattern.split(".");
    // One segment would name a resource, never a key.
    return segments.length < 2 || segments.includes("")
      ? nothing
      : (leaf): boolean => matches(segments, leaf.key);
  }
  const listed: unknown = pick["permissions"];
  if (Array.isArray(listed)) {
    const keys = new Set(
      listed.flatMap((item: unknown) =>
        isRecord(item) && typeof item["key"] === "string" ? [item["key"]] : [],
      ),
    );
    return (leaf) => keys.has(leaf.key);
  }
  return nothing;
}

/**
 * The keys the creator may put on a key of `kind` in `tenant`; empty for a
 * creator `decideCredential` refuses.
 */
function ceiling(
  internals: InstanceInternals,
  tenant: string | undefined,
  kind: "user" | "service",
): ReadonlySet<string> {
  const { instance, subject } = internals;
  const creator = subject.principal;
  if (
    creator === null ||
    creator.kind === "link" ||
    creator.kind === "feed" ||
    creator.kind === "contact" ||
    "credential" in creator ||
    (tenant !== undefined && !instance.tenants().includes(tenant))
  ) {
    return new Set();
  }
  let held: readonly Permission[];
  try {
    if (kind === "service") {
      held =
        tenant === undefined ? [] : instance.assignablePermissions({ tenant });
    } else {
      held = instance.grantedPermissions(compact({ tenant, reachable: true }));
    }
  } catch {
    return new Set();
  }
  return new Set(
    held
      .filter(
        (leaf) =>
          coveredByDelegation(
            leaf,
            subject.delegation,
            undefined,
            subject.actor !== undefined,
          ) === undefined,
      )
      .map((leaf) => leaf.key),
  );
}

/**
 * Splits what `pick` names into the permissions the subject of `permdock` may
 * put on an API key and the ones it may not. The ceiling is
 * `grantedPermissions({ reachable: true })` in the key's tenant, narrowed by
 * the creator's own delegation; `meta.interactiveOnly` permissions and
 * permissions only global roles allow are always refused. A listing for a key
 * form, never a decision: `decideCredential` still decides the request. An
 * instance built from a snapshot lists nothing.
 */
export function credentialPermissions(
  permdock: InstanceHandle,
  pick: CredentialPermissionPick | readonly CredentialPermissionPick[],
  options: CredentialPermissionsOptions = {},
): CredentialPermissions {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return NOTHING;
  }
  const tenant = options.tenant ?? internals.subject.principal?.tenant;
  const named = (Array.isArray(pick) ? pick : [pick]).map((item: unknown) =>
    picks(internals, item, tenant),
  );
  const held = ceiling(
    internals,
    tenant,
    options.kind === "service" ? "service" : "user",
  );
  const permissions: Permission[] = [];
  const refused: CredentialPermissionRefusal[] = [];
  for (const leaf of listPermissions(internals.policy.permissions)) {
    if (!named.some((names) => names(leaf))) {
      continue;
    }
    if (leaf.meta.interactiveOnly === true) {
      refused.push({ permission: leaf, cause: "interactive-only" });
    } else if (isGlobalPermission(internals.policy, leaf)) {
      refused.push({ permission: leaf, cause: "global" });
    } else if (held.has(leaf.key)) {
      permissions.push(leaf);
    } else {
      refused.push({ permission: leaf, cause: "not-held" });
    }
  }
  return Object.freeze({
    permissions: Object.freeze(permissions),
    refused: Object.freeze(refused.map((entry) => Object.freeze(entry))),
  });
}
