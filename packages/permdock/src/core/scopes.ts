import type { AppData } from "./app-data.ts";
import type { Permission, PermissionTree } from "./permission-types.ts";
import type { Membership, Subject } from "./subject.ts";

import { readAppData } from "./app-data.ts";
import { isRecord } from "./compact.ts";
import { byCodePoint } from "./compare.ts";
import { expirySeconds } from "./expiry.ts";
import { freezeCopy } from "./freeze.ts";
import { idText } from "./ids.ts";
import { isForbiddenKey } from "./paths.ts";

/**
 * Support-session rules declared on a scope: `kind` matches `act.session_kind`,
 * and `forbid` names permissions denied during that session kind even when
 * writes are allowed.
 */
export type ScopeSupportInput = {
  readonly kind: string;
  readonly forbid?: readonly (Permission | PermissionTree)[];
};

/** Normalised support-session rules on a declared scope. */
export type ScopeSupport = {
  readonly kind: string;
  readonly forbid: readonly string[];
};

/**
 * One entry of `definePolicy({ scopes })`: the row field holding the scope id,
 * its parent scope (`within`), or the root scope it manages (`manages`).
 */
export type ScopeDeclaration = {
  readonly key: string;
  readonly within?: string;
  readonly manages?: string;
  readonly support?: ScopeSupportInput;
};

export type PolicyScopesInput = Readonly<Record<string, ScopeDeclaration>>;

/**
 * A declared scope, in declaration order. `key` is absent only on the implicit
 * `tenant` / `team` pair of a policy that declares no scopes.
 */
export type Scope = {
  readonly name: string;
  readonly key?: string;
  readonly within?: string;
  readonly manages?: string;
  readonly support?: ScopeSupport;
};

/**
 * The names `role(..., { on })`, `memberOf` and memberships may use: declared
 * names plus the aliases.
 */
export type ScopeNames<S> = [S] extends [PolicyScopesInput]
  ? string extends keyof S
    ? string
    : (keyof S & string) | "tenant" | "team"
  : string;

const RESERVED: ReadonlySet<string> = new Set(["global", "resource"]);
const NAME = /^[a-z][a-z0-9_]*$/u;

/**
 * A policy without `scopes` keeps the historical pair: `tenant`, and `team`
 * inside it.
 */
const IMPLICIT: readonly Scope[] = Object.freeze([
  Object.freeze({ name: "tenant" }),
  Object.freeze({ name: "team", within: "tenant" }),
]);

function fail(message: string): never {
  throw new Error(`PermDock: ${message}`);
}

function isPermissionLeaf(value: unknown): value is Permission {
  return (
    isRecord(value) &&
    typeof value["key"] === "string" &&
    typeof value["resource"] === "string" &&
    typeof value["action"] === "string" &&
    "meta" in value
  );
}

function collectTreeKeys(
  node: Readonly<Record<string, unknown>>,
  keys: Set<string>,
  seen: Set<object>,
): number {
  if (seen.has(node)) {
    return 0;
  }
  seen.add(node);
  let count = 0;
  for (const child of Object.values(node)) {
    if (isPermissionLeaf(child)) {
      keys.add(child.key);
      count += 1;
    } else if (isRecord(child)) {
      count += collectTreeKeys(child, keys, seen);
    }
  }
  return count;
}

function collectForbidKeys(
  name: string,
  items: readonly (Permission | PermissionTree)[],
): readonly string[] {
  const keys = new Set<string>();
  const walk = (item: unknown): void => {
    if (isPermissionLeaf(item)) {
      keys.add(item.key);
      return;
    }
    if (Array.isArray(item)) {
      for (const child of item) {
        walk(child);
      }
      return;
    }
    if (isRecord(item) && collectTreeKeys(item, keys, new Set()) > 0) {
      return;
    }
    fail(`scopes.${name}.support.forbid entries must be permission references`);
  };
  for (const item of items) {
    walk(item);
  }
  return Object.freeze([...keys].toSorted(byCodePoint));
}

function normalizeScopeSupport(
  name: string,
  input: ScopeSupportInput | undefined,
  seenKinds: Set<string>,
): ScopeSupport | undefined {
  if (input === undefined) {
    return undefined;
  }
  if (!isRecord(input)) {
    fail(`scopes.${name}.support must be an object`);
  }
  const kind = input.kind;
  if (typeof kind !== "string" || !NAME.test(kind)) {
    fail(`scopes.${name}.support.kind must be lower snake case`);
  }
  if (seenKinds.has(kind)) {
    fail(`scopes.${name}.support.kind '${kind}' is already declared`);
  }
  seenKinds.add(kind);
  const rawForbid = input.forbid;
  if (rawForbid !== undefined && !Array.isArray(rawForbid)) {
    fail(`scopes.${name}.support.forbid must be an array`);
  }
  const forbid =
    rawForbid === undefined
      ? Object.freeze([])
      : collectForbidKeys(
          name,
          // SAFETY: Array.isArray checked above; collectForbidKeys validates each entry.
          rawForbid as readonly (Permission | PermissionTree)[],
        );
  return Object.freeze({ kind, forbid });
}

/**
 * Validates `definePolicy({ scopes })`. Declaration order is the scope order;
 * every scope after the first either names an earlier non-managing scope in
 * `within`, or names the first scope in `manages` as the root of its own
 * managing-party tree. A scope named `tenant` is the first and `team` the
 * second, so the aliases never point at two different scopes.
 */
export function defineScopes(
  input: PolicyScopesInput | undefined,
): readonly Scope[] {
  if (input === undefined) {
    return Object.freeze([]);
  }
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    fail("definePolicy({ scopes }) must be an object");
  }
  const out: Scope[] = [];
  const seen = new Set<string>();
  const managing = new Set<string>();
  const seenKinds = new Set<string>();
  for (const name of Object.keys(input)) {
    if (isForbiddenKey(name) || RESERVED.has(name) || !NAME.test(name)) {
      fail(
        `scope name '${name}' must be lower snake case and not global or resource`,
      );
    }
    const declaration = input[name];
    if (
      declaration === undefined ||
      declaration === null ||
      typeof declaration !== "object" ||
      typeof declaration.key !== "string" ||
      declaration.key === ""
    ) {
      fail(`scopes.${name} needs a key`);
    }
    const index = out.length;
    if (name === "tenant" && index !== 0) {
      fail("scope 'tenant' must be declared first");
    }
    if (name === "team" && index !== 1) {
      fail("scope 'team' must be declared second");
    }
    const within = declaration.within;
    const manages = declaration.manages;
    if (manages !== undefined) {
      if (within !== undefined) {
        fail(`scopes.${name} cannot declare both manages and within`);
      }
      const root = out[0]?.name;
      if (index === 0 || root === undefined || manages !== root) {
        fail(
          root === undefined
            ? `scopes.${name}.manages cannot be declared on the first scope`
            : `scopes.${name}.manages must name the first scope '${root}'`,
        );
      }
      managing.add(name);
    }
    if (within !== undefined) {
      if (!seen.has(within)) {
        fail(
          `scopes.${name}.within names '${within}', which is not declared before it`,
        );
      }
      if (managing.has(within)) {
        fail(
          `scopes.${name}.within cannot sit inside managing scope '${within}'`,
        );
      }
    }
    if (name === "team" && within === undefined && seen.has("tenant")) {
      fail("scopes.team needs within: 'tenant'");
    }
    if (index > 0 && within === undefined && manages === undefined) {
      fail(
        `scopes.${name} needs within or manages: every scope after the first sits inside an earlier one or manages the root`,
      );
    }
    const support = normalizeScopeSupport(name, declaration.support, seenKinds);
    seen.add(name);
    out.push(
      Object.freeze({
        name,
        key: declaration.key,
        ...(within === undefined ? {} : { within }),
        ...(manages === undefined ? {} : { manages }),
        ...(support === undefined ? {} : { support }),
      }),
    );
  }
  return Object.freeze(out);
}

/**
 * The scopes a policy or snapshot evaluates with: the declared list, or the
 * implicit pair.
 */
export function scopeList(
  declared: readonly Scope[] | undefined,
): readonly Scope[] {
  return declared === undefined || declared.length === 0 ? IMPLICIT : declared;
}

/** A declared name, or an alias: `tenant` is the first scope, `team` the second. */
export function resolveScope(
  scopes: readonly Scope[],
  name: unknown,
): string | undefined {
  if (typeof name !== "string") {
    return undefined;
  }
  if (scopes.some((scope) => scope.name === name)) {
    return name;
  }
  if (name === "tenant") {
    return scopes[0]?.name;
  }
  if (name === "team") {
    const second = scopes[1];
    return second?.manages === undefined ? second?.name : undefined;
  }
  return undefined;
}

export function isManagingScope(scope: Scope | undefined): boolean {
  return scope?.manages !== undefined;
}

export function managingScopes(scopes: readonly Scope[]): readonly Scope[] {
  return scopes.filter((scope) => scope.manages !== undefined);
}

export function findScope(
  scopes: readonly Scope[],
  name: string,
): Scope | undefined {
  return scopes.find((scope) => scope.name === name);
}

/** `name` and its ancestors, innermost first. */
export function scopeChain(
  scopes: readonly Scope[],
  name: string,
): readonly string[] {
  const chain: string[] = [];
  let current = findScope(scopes, name);
  while (current !== undefined && !chain.includes(current.name)) {
    chain.push(current.name);
    current =
      current.within === undefined
        ? undefined
        : findScope(scopes, current.within);
  }
  return chain;
}

/** The scope the active tenant selects an instance of: the first declared one. */
export function rootScope(scopes: readonly Scope[]): string | undefined {
  return scopes[0]?.name;
}

/**
 * The id a membership holds for `scope`: its own id, or the `within` entry of
 * an ancestor.
 */
export function scopeIdOf(
  membership: Membership,
  scope: string,
): string | undefined {
  if (membership.scope === scope) {
    return membership.id;
  }
  const within = membership.within;
  if (within === undefined || !Object.hasOwn(within, scope)) {
    return undefined;
  }
  return within[scope];
}

/**
 * The instance of the first scope a membership sits in; what the active tenant
 * selects.
 */
export function tenantOf(
  membership: Membership,
  scopes: readonly Scope[],
): string | undefined {
  const root = rootScope(scopes);
  return root === undefined ? undefined : scopeIdOf(membership, root);
}

/**
 * The owner id for custom roles held on `membership`: the tenant id for scopes
 * in the root tree, or the managing-scope instance id for a managing scope.
 */
export function customRoleOwnerOf(
  membership: Membership,
  scopes: readonly Scope[],
): string | undefined {
  const tenant = tenantOf(membership, scopes);
  if (tenant !== undefined) {
    return tenant;
  }
  if (
    membership.scope !== undefined &&
    isManagingScope(findScope(scopes, membership.scope))
  ) {
    return membership.id;
  }
  return undefined;
}

/**
 * A non-empty string. Unlike `isId` in `./ids.ts` it has no length cap:
 * membership fields come from the app, not the wire.
 */
function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function roleList(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  return value.filter((item): item is string => typeof item === "string");
}

/**
 * The canonical form of one membership, or `undefined` when it is malformed
 * (fail-closed: it grants nothing). A named membership is `{ scope, id, within
 * }` with one `within` entry per ancestor of `scope`; the `tenant` / `team`
 * input shape and alias names normalise to it. A resource membership keeps
 * `on`. Shapes are exclusive.
 */
export function normalizeMembership(
  input: unknown,
  scopes: readonly Scope[],
): Membership | undefined {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    return undefined;
  }
  // SAFETY: input is a non-null, non-array object checked above; each field is checked below.
  const raw = input as Record<string, unknown>;
  const roles = roleList(raw["roles"]);
  if (roles === undefined) {
    return undefined;
  }
  const extra: {
    via?: string;
    expiresAt?: number;
    grantedBy?: string;
    reason?: string;
    eligible?: readonly string[];
    member?: { readonly group: string };
    managedBy?: "idp";
    entitlements?: readonly string[];
    plans?: readonly string[];
    keep?: readonly string[];
    x?: AppData;
  } = {};
  if (raw["x"] !== undefined) {
    const x = readAppData(undefined, raw["x"]);
    if (x !== undefined) {
      extra.x = freezeCopy(x);
    }
  }
  if (typeof raw["via"] === "string") {
    extra.via = raw["via"];
  }
  // Null or absent never expires; a value PermDock cannot read as an instant
  // drops the membership rather than let it live forever.
  if (raw["expiresAt"] !== undefined && raw["expiresAt"] !== null) {
    const expiresAt = expirySeconds(raw["expiresAt"]);
    if (expiresAt === undefined) {
      return undefined;
    }
    extra.expiresAt = expiresAt;
  }
  if (typeof raw["grantedBy"] === "string" && raw["grantedBy"] !== "") {
    extra.grantedBy = raw["grantedBy"];
  }
  if (typeof raw["reason"] === "string" && raw["reason"] !== "") {
    extra.reason = raw["reason"];
  }
  const eligible = roleList(raw["eligible"]);
  if (eligible !== undefined && eligible.length > 0) {
    extra.eligible = Object.freeze([...eligible]);
  }
  const rawMember = raw["member"];
  const member = isRecord(rawMember) ? rawMember["group"] : undefined;
  if (typeof member === "string" && member !== "") {
    extra.member = Object.freeze({ group: member });
  }
  if (raw["managedBy"] === "idp") {
    extra.managedBy = "idp";
  }
  if (Array.isArray(raw["entitlements"])) {
    const seats = raw["entitlements"].filter(
      (item): item is string => typeof item === "string" && item !== "",
    );
    if (seats.length > 0) {
      extra.entitlements = Object.freeze(seats);
    }
  }
  if (Array.isArray(raw["plans"])) {
    const held = raw["plans"].filter(
      (item): item is string => typeof item === "string" && item !== "",
    );
    if (held.length > 0) {
      extra.plans = Object.freeze(held);
    }
  }
  if (raw["keep"] !== undefined) {
    if (!Array.isArray(raw["keep"]) || !raw["keep"].every(isNonEmptyString)) {
      return undefined;
    }
    extra.keep = Object.freeze([...raw["keep"]]);
  }
  if (raw["tenant"] !== undefined || raw["team"] !== undefined) {
    return undefined;
  }
  const named = raw["scope"] !== undefined || raw["id"] !== undefined;
  const on = raw["on"];
  if (on !== undefined) {
    if (named || on === null || typeof on !== "object") {
      return undefined;
    }
    // SAFETY: on is a non-null object checked above; resource and id are checked below.
    const target = on as Record<string, unknown>;
    const targetId = idText(target["id"]);
    if (!isNonEmptyString(target["resource"]) || targetId === undefined) {
      return undefined;
    }
    return Object.freeze({
      on: Object.freeze({ resource: target["resource"], id: targetId }),
      roles: Object.freeze([...roles]),
      ...extra,
    });
  }
  if (!named) {
    return undefined;
  }
  const scope = resolveScope(scopes, raw["scope"]);
  let within: Record<string, unknown> = {};
  if (raw["within"] !== undefined) {
    if (
      raw["within"] === null ||
      typeof raw["within"] !== "object" ||
      Array.isArray(raw["within"])
    ) {
      return undefined;
    }
    // SAFETY: within is a non-null, non-array object checked above; its values stay unknown.
    within = raw["within"] as Record<string, unknown>;
  }
  const text = idText(raw["id"]);
  if (scope === undefined || text === undefined) {
    return undefined;
  }
  const ancestors = scopeChain(scopes, scope).slice(1);
  const resolved: Record<string, string> = {};
  for (const key of Object.keys(within)) {
    if (isForbiddenKey(key)) {
      return undefined;
    }
    const name = resolveScope(scopes, key);
    const value = idText(within[key]);
    if (name !== undefined && ancestors.includes(name) && value !== undefined) {
      resolved[name] = value;
    }
  }
  if (ancestors.some((name) => resolved[name] === undefined)) {
    return undefined;
  }
  return Object.freeze({
    scope,
    id: text,
    ...(ancestors.length === 0 ? {} : { within: Object.freeze(resolved) }),
    roles: Object.freeze([...roles]),
    ...extra,
  });
}

export function normalizeMemberships(
  input: unknown,
  scopes: readonly Scope[],
): readonly Membership[] {
  if (!Array.isArray(input)) {
    return [];
  }
  const out: Membership[] = [];
  for (const item of input) {
    const membership = normalizeMembership(item, scopes);
    if (membership !== undefined) {
      out.push(membership);
    }
  }
  return out;
}

/**
 * Whether a named membership applies under the active tenant: a membership
 * whose chain includes the first scope counts only inside the active tenant.
 */
export function activeFor(
  membership: Membership,
  scopes: readonly Scope[],
  active: string | undefined,
): boolean {
  const root = rootScope(scopes);
  if (
    root === undefined ||
    membership.scope === undefined ||
    !scopeChain(scopes, membership.scope).includes(root)
  ) {
    return true;
  }
  return active !== undefined && scopeIdOf(membership, root) === active;
}

/**
 * Whether `membership` counts for `key`: always, unless a suspension limits it
 * to `keep`.
 */
export function keepsPermission(membership: Membership, key: string): boolean {
  return membership.keep === undefined || membership.keep.includes(key);
}

/**
 * The subject as it stands for one permission: memberships a suspension limits
 * to other permissions are left out. The same object when none is.
 */
export function subjectForPermission(subject: Subject, key: string): Subject {
  const principal = subject.principal;
  const memberships = principal?.memberships;
  if (
    principal === null ||
    memberships === undefined ||
    memberships.every((membership) => keepsPermission(membership, key))
  ) {
    return subject;
  }
  return {
    ...subject,
    principal: {
      ...principal,
      memberships: memberships.filter((membership) =>
        keepsPermission(membership, key),
      ),
    },
  };
}
