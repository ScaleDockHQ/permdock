import type { Permission, PermissionTree } from "../core/permission-types.ts";

import { isRecord } from "../core/compact.ts";
import { findPermission, isPermission } from "../core/permission-registry.ts";
import { oauthSchemes, oauthScopesOf } from "./oauth-security.ts";

export const HTTP_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "PUT",
  "POST",
  "DELETE",
  "OPTIONS",
  "HEAD",
  "PATCH",
  "TRACE",
  "QUERY",
]);

/**
 * Who enforces an operation. `kernel` is the default: the server kernel checks
 * the permission before the handler runs. `handler` marks an operation whose
 * handler checks the permission itself, so a kernel gate must not require an
 * entry for it.
 */
export type OperationEnforcement = "kernel" | "handler";

/**
 * One declared operation: a permission, or a permission with the operation id a
 * tool name uses, the OAuth scopes that reach it and who enforces it, or only
 * OAuth scopes for a route that checks no permission (`protect(null)`). A route
 * that checks no permission may leave `oauthScopes` out, even as `{}`, when
 * `operationPermissions`'s `oauthScopes` option sets scopes for its method; it
 * then takes those.
 */
export type OperationEntry =
  | Permission
  | {
      readonly permission: Permission;
      readonly operationId?: string;
      readonly oauthScopes?: readonly string[];
      readonly enforcement?: OperationEnforcement;
    }
  | {
      readonly permission?: undefined;
      readonly operationId?: string;
      readonly oauthScopes?: readonly string[];
      readonly enforcement?: OperationEnforcement;
    };

/**
 * The permission of each operation of an API, declared once and read by the
 * HTTP gate and by `permdock/mcp`'s `permissionFor`, so a REST route and the
 * MCP tool that calls it can never disagree.
 */
export type OperationPermissions = OperationLookup & {
  /** The operations the kernel enforces; an entry with no `enforcement` is one. */
  readonly kernel: OperationLookup;
  /** The operations whose handler enforces them. */
  readonly handler: OperationLookup;
};

/** The lookups of a set of operations. */
export type OperationLookup = {
  /**
   * The permission of a request: the declared operation whose method and path
   * template match, a literal segment winning over a `{param}`. `undefined` for
   * an undeclared operation, which a gate denies, and for an operation that
   * declares only OAuth scopes. A `HEAD` request matches the `GET` entry of its
   * path when no `HEAD` entry matches.
   */
  forRequest: (method: string, path: string) => Permission | undefined;
  /**
   * The permission of an operation id; pass it as `permissionFor` when tool
   * names are operation ids.
   */
  forOperation: (id: string) => Permission | undefined;
  oauthScopesForRequest: (
    method: string,
    path: string,
  ) => readonly string[] | undefined;
  oauthScopesForOperation: (id: string) => readonly string[] | undefined;
  /**
   * Every declared operation in declaration order, with the key's method
   * upper-cased and its path template as written. `testOperationCoverage` and
   * `permdock doctor` (PD091) compare it with an OpenAPI document.
   */
  entries: () => readonly OperationDeclaration[];
};

/** One declared operation as `OperationPermissions.entries()` lists it. */
export type OperationDeclaration = {
  readonly method: string;
  readonly path: string;
  readonly permission?: Permission;
  readonly operationId?: string;
  readonly oauthScopes?: readonly string[];
  readonly enforcement: OperationEnforcement;
};

/**
 * `x-permdock-oauthScopes` when set; `invalid` when it is not a list of
 * strings.
 */
function oauthScopesExtension(
  operation: Record<string, unknown>,
): readonly string[] | "invalid" | undefined {
  if (!Object.hasOwn(operation, "x-permdock-oauthScopes")) {
    return undefined;
  }
  const value = operation["x-permdock-oauthScopes"];
  if (!Array.isArray(value)) {
    return "invalid";
  }
  const scopes: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") {
      return "invalid";
    }
    scopes.push(item);
  }
  return scopes;
}

/** An OpenAPI operation `operationPermissionsFromOpenApi` read. */
export type OpenApiOperationRef = {
  readonly method: string;
  readonly path: string;
  readonly operationId?: string;
};

/** Why `operationPermissionsFromOpenApi` left an operation out. */
export type OperationSkipCause =
  | "no-permission"
  | "several-permissions"
  | "unknown-permission"
  | "invalid-extension"
  | "public"
  | "handler";

/** Every skip cause, for a table or an exhaustive switch. */
export const OPERATION_SKIP_CAUSES: readonly OperationSkipCause[] = [
  "no-permission",
  "several-permissions",
  "unknown-permission",
  "invalid-extension",
  "public",
  "handler",
];

type Route = {
  readonly method: string;
  readonly path: string;
  readonly operationId?: string;
  readonly segments: readonly string[];
  readonly permission: Permission | undefined;
  readonly oauthScopes?: readonly string[];
  readonly enforcement: OperationEnforcement;
};

function segmentsOf(path: string): readonly string[] {
  return path.split("/").filter((segment) => segment !== "");
}

function isParam(segment: string): boolean {
  return segment.startsWith("{") && segment.endsWith("}");
}

type TrieMatch = {
  readonly route: Route;
  readonly literals: number;
  readonly order: number;
};

type TrieNode = {
  readonly literals: Map<string, TrieNode>;
  param?: TrieNode;
  match?: TrieMatch;
};

function createTrieNode(): TrieNode {
  return { literals: new Map() };
}

function insertRoute(root: TrieNode, route: Route, order: number): void {
  let node = root;
  let literals = 0;
  for (const segment of route.segments) {
    if (isParam(segment)) {
      node.param ??= createTrieNode();
      node = node.param;
    } else {
      let child = node.literals.get(segment);
      if (child === undefined) {
        child = createTrieNode();
        node.literals.set(segment, child);
      }
      node = child;
      literals += 1;
    }
  }
  node.match ??= { route, literals, order };
}

function betterMatch(
  left: TrieMatch | undefined,
  right: TrieMatch | undefined,
): TrieMatch | undefined {
  if (left === undefined) {
    return right;
  }
  if (right === undefined) {
    return left;
  }
  if (right.literals !== left.literals) {
    return right.literals > left.literals ? right : left;
  }
  return right.order < left.order ? right : left;
}

function searchTrie(
  node: TrieNode,
  segments: readonly string[],
  index: number,
): TrieMatch | undefined {
  if (index === segments.length) {
    return node.match;
  }
  const segment = segments[index];
  if (segment === undefined) {
    return undefined;
  }
  const literalChild = node.literals.get(segment);
  const literalHit =
    literalChild === undefined
      ? undefined
      : searchTrie(literalChild, segments, index + 1);
  if (literalHit !== undefined && literalHit.literals === segments.length) {
    return literalHit;
  }
  const paramHit =
    node.param === undefined
      ? undefined
      : searchTrie(node.param, segments, index + 1);
  return betterMatch(literalHit, paramHit);
}

function buildMethodTries(
  subset: readonly Route[],
): ReadonlyMap<string, TrieNode> {
  const byMethod = new Map<string, TrieNode>();
  for (const [order, route] of subset.entries()) {
    let root = byMethod.get(route.method);
    if (root === undefined) {
      root = createTrieNode();
      byMethod.set(route.method, root);
    }
    insertRoute(root, route, order);
  }
  return byMethod;
}

type EntryObject = Exclude<OperationEntry, Permission>;

function isEntryObject(entry: OperationEntry): entry is EntryObject {
  return !isPermission(entry);
}

function enforcementOf(
  key: string,
  entry: OperationEntry,
): OperationEnforcement {
  if (!isEntryObject(entry) || entry.enforcement === undefined) {
    return "kernel";
  }
  const value: unknown = entry.enforcement;
  if (value !== "kernel" && value !== "handler") {
    throw new TypeError(
      `PermDock: operation '${key}' sets enforcement to '${String(value)}', which must be 'kernel' or 'handler'`,
    );
  }
  return value;
}

function scopesOf(
  key: string,
  entry: OperationEntry,
): readonly string[] | undefined {
  if (!isEntryObject(entry) || entry.oauthScopes === undefined) {
    return undefined;
  }
  const scopes: readonly unknown[] = entry.oauthScopes;
  if (
    scopes.length === 0 ||
    !scopes.every((scope) => typeof scope === "string" && scope !== "")
  ) {
    throw new TypeError(
      `PermDock: operation '${key}' sets oauthScopes, which must be a non-empty list of scope names`,
    );
  }
  return Object.freeze([...entry.oauthScopes]);
}

/** The options of `operationPermissions`. */
export type OperationPermissionsOptions = {
  /** A prefix requests carry and the keys do not, such as `/api/v1`. */
  readonly base?: string;
  /**
   * The OAuth scopes of every operation of a method, keyed by the method in any
   * case, such as `{ GET: ["api:read"], POST: ["api:write"] }`. An entry's own
   * `oauthScopes` replace them, and a `HEAD` operation takes the `GET` scopes
   * when no `HEAD` key is set. An entry with no permission and no `oauthScopes`
   * takes its method's scopes, so a map of routes that check no permission
   * lists only the operations whose scopes differ from their method's; one
   * whose method has no scopes here throws.
   */
  readonly oauthScopes?: Readonly<Record<string, readonly string[]>>;
};

function methodScopesOf(
  byMethod: OperationPermissionsOptions["oauthScopes"],
): ReadonlyMap<string, readonly string[]> {
  const scopes = new Map<string, readonly string[]>();
  for (const [name, list] of Object.entries(byMethod ?? {})) {
    const method = name.toUpperCase();
    if (!HTTP_METHODS.has(method)) {
      throw new TypeError(
        `PermDock: oauthScopes names '${name}', which is not an HTTP method such as GET or POST`,
      );
    }
    const items: readonly unknown[] = Array.isArray(list) ? list : [];
    if (
      items.length === 0 ||
      !items.every((scope) => typeof scope === "string" && scope !== "")
    ) {
      throw new TypeError(
        `PermDock: oauthScopes.${name} must be a non-empty list of scope names`,
      );
    }
    scopes.set(method, Object.freeze([...list]));
  }
  const get = scopes.get("GET");
  if (get !== undefined && !scopes.has("HEAD")) scopes.set("HEAD", get);
  return scopes;
}

/**
 * Operations as `"METHOD /path/{param}"` keys, the OpenAPI path template, to a
 * permission. `base` is a prefix requests carry and the keys do not
 * (`/api/v1`); `oauthScopes` gives every operation of a method its scopes,
 * including a route that checks no permission and declares none (`{}`). A key
 * that is not a method and a path throws.
 */
export function operationPermissions(
  operations: Readonly<Record<string, OperationEntry>>,
  options: OperationPermissionsOptions = {},
): OperationPermissions {
  const byMethod = methodScopesOf(options.oauthScopes);
  const routes: Route[] = [];
  const byId = new Map<string, Route>();
  for (const [key, entry] of Object.entries(operations)) {
    const space = key.indexOf(" ");
    const method = key.slice(0, space).toUpperCase();
    const path = key.slice(space + 1).trim();
    if (space <= 0 || !HTTP_METHODS.has(method) || !path.startsWith("/")) {
      throw new TypeError(
        `PermDock: operation '${key}' must be a method and a path, such as 'GET /customers/{id}'`,
      );
    }
    const declared = scopesOf(key, entry);
    const fallback = byMethod.get(method);
    if (
      isEntryObject(entry) &&
      (entry.permission === undefined
        ? declared === undefined && fallback === undefined
        : !isPermission(entry.permission))
    ) {
      throw new TypeError(
        entry.permission === undefined && byMethod.size > 0
          ? `PermDock: operation '${key}' sets no permission and no oauthScopes, and the oauthScopes option sets none for ${method}`
          : `PermDock: operation '${key}' needs a permission, oauthScopes or both`,
      );
    }
    const oauthScopes = declared ?? fallback;
    const route: Route = {
      method,
      path,
      ...(isEntryObject(entry) && entry.operationId !== undefined
        ? { operationId: entry.operationId }
        : {}),
      segments: segmentsOf(path),
      permission: isEntryObject(entry) ? entry.permission : entry,
      ...(oauthScopes === undefined ? {} : { oauthScopes }),
      enforcement: enforcementOf(key, entry),
    };
    routes.push(route);
    if (isEntryObject(entry) && entry.operationId !== undefined) {
      byId.set(entry.operationId, route);
    }
  }
  const base = segmentsOf(options.base ?? "");
  const lookupOf = (
    subset: readonly Route[],
    ids: ReadonlyMap<string, Route>,
  ): OperationLookup => {
    const tries = buildMethodTries(subset);
    const matchSegments = (
      upper: string,
      segments: readonly string[],
    ): Route | undefined => {
      const root = tries.get(upper);
      return root === undefined
        ? undefined
        : searchTrie(root, segments, 0)?.route;
    };
    const match = (method: string, path: string): Route | undefined => {
      const full = segmentsOf(path.split("?")[0] ?? "");
      if (base.some((segment, index) => full[index] !== segment)) {
        return undefined;
      }
      const segments = base.length === 0 ? full : full.slice(base.length);
      const upper = method.toUpperCase();
      const route = matchSegments(upper, segments);
      return route === undefined && upper === "HEAD"
        ? matchSegments("GET", segments)
        : route;
    };
    return {
      forRequest(method, path): Permission | undefined {
        return match(method, path)?.permission;
      },
      forOperation(id): Permission | undefined {
        return ids.get(id)?.permission;
      },
      oauthScopesForRequest(method, path): readonly string[] | undefined {
        return match(method, path)?.oauthScopes;
      },
      oauthScopesForOperation(id): readonly string[] | undefined {
        return ids.get(id)?.oauthScopes;
      },
      entries(): readonly OperationDeclaration[] {
        return subset.map((route) => ({
          method: route.method,
          path: route.path,
          ...(route.permission === undefined
            ? {}
            : { permission: route.permission }),
          ...(route.operationId === undefined
            ? {}
            : { operationId: route.operationId }),
          ...(route.oauthScopes === undefined
            ? {}
            : { oauthScopes: route.oauthScopes }),
          enforcement: route.enforcement,
        }));
      },
    };
  };
  const idsOf = (subset: readonly Route[]): ReadonlyMap<string, Route> =>
    new Map(
      subset.flatMap((route): [string, Route][] =>
        route.operationId === undefined ? [] : [[route.operationId, route]],
      ),
    );
  const only = (enforcement: OperationEnforcement): readonly Route[] =>
    routes.filter((route) => route.enforcement === enforcement);
  const kernel = only("kernel");
  const handler = only("handler");
  return {
    ...lookupOf(routes, byId),
    kernel: lookupOf(kernel, idsOf(kernel)),
    handler: lookupOf(handler, idsOf(handler)),
  };
}

/**
 * The operation permissions an OpenAPI document declares: every operation whose
 * `x-permdock-permissions` names exactly one permission of `tree`, keyed by its
 * method, path and `operationId`, and every operation that has OAuth scopes and
 * names no permission (a scope-only entry). Scopes come from
 * `x-permdock-oauthScopes` when set, else `operation.security`, else
 * `document.security`, for `oauth2` and `openIdConnect` schemes.
 * `x-permdock-enforcement` is `kernel` (the default) or `handler`. An operation
 * naming several or an unknown key, an invalid extension, a removed
 * `x-authorization` or `x-oauth-scopes`, or `security: []` is left out, so a
 * gate denies it; `onSkip` hears each one with its cause. Emission still writes
 * `x-permdock-*` and `security`.
 */
export function operationPermissionsFromOpenApi(
  document: unknown,
  tree: PermissionTree,
  options: {
    readonly base?: string;
    readonly onSkip?: (
      operation: OpenApiOperationRef,
      cause: OperationSkipCause,
    ) => void;
    /**
     * Internal operations (for example admin or private routes omitted from
     * public OpenAPI) merged alongside the document. A key that also appears in
     * the OpenAPI document with a different permission, scope list or
     * enforcement throws a `TypeError`.
     */
    readonly internal?: Readonly<Record<string, OperationEntry>>;
  } = {},
): OperationPermissions {
  const operations: Record<string, OperationEntry> = {};
  const schemes = oauthSchemes(document);
  const documentSecurity = isRecord(document)
    ? document["security"]
    : undefined;
  const paths =
    isRecord(document) && isRecord(document["paths"]) ? document["paths"] : {};
  for (const [path, item] of Object.entries(paths)) {
    if (!isRecord(item)) {
      continue;
    }
    for (const [method, operation] of Object.entries(item)) {
      if (!HTTP_METHODS.has(method.toUpperCase()) || !isRecord(operation)) {
        continue;
      }
      const operationId = operation["operationId"];
      const ref: OpenApiOperationRef = {
        method: method.toUpperCase(),
        path,
        ...(typeof operationId === "string" ? { operationId } : {}),
      };
      // x-authorization and x-oauth-scopes were removed in 0.41; an operation
      // that still carries one is left out, so a gate denies it instead of
      // losing its permission or its scopes.
      if (
        Object.hasOwn(operation, "x-authorization") ||
        Object.hasOwn(operation, "x-oauth-scopes")
      ) {
        options.onSkip?.(ref, "invalid-extension");
        continue;
      }
      const enforcement = operation["x-permdock-enforcement"];
      if (
        enforcement !== undefined &&
        enforcement !== "kernel" &&
        enforcement !== "handler"
      ) {
        options.onSkip?.(ref, "invalid-extension");
        continue;
      }
      const mode: OperationEnforcement | undefined =
        enforcement === "kernel" || enforcement === "handler"
          ? enforcement
          : undefined;
      const security = Object.hasOwn(operation, "security")
        ? operation["security"]
        : documentSecurity;
      const extensionScopes = oauthScopesExtension(operation);
      if (extensionScopes === "invalid") {
        options.onSkip?.(ref, "invalid-extension");
        continue;
      }
      const scopes = extensionScopes ?? oauthScopesOf(security, schemes);
      const keys = operation["x-permdock-permissions"];
      let permission: Permission | undefined;
      if (keys === undefined) {
        if (scopes.length === 0) {
          const open = Array.isArray(security) && security.length === 0;
          options.onSkip?.(
            ref,
            open ? "public" : mode === "handler" ? "handler" : "no-permission",
          );
          continue;
        }
      } else {
        if (
          !Array.isArray(keys) ||
          !keys.every((key) => typeof key === "string")
        ) {
          options.onSkip?.(ref, "invalid-extension");
          continue;
        }
        const [key] = keys;
        if (key === undefined || keys.length !== 1) {
          options.onSkip?.(
            ref,
            key === undefined ? "no-permission" : "several-permissions",
          );
          continue;
        }
        permission = findPermission(tree, key);
        if (permission === undefined) {
          options.onSkip?.(ref, "unknown-permission");
          continue;
        }
      }
      const extras = {
        ...(typeof operationId === "string" ? { operationId } : {}),
        ...(scopes.length === 0 ? {} : { oauthScopes: scopes }),
        ...(mode === undefined ? {} : { enforcement: mode }),
      };
      const label = `${ref.method} ${path}`;
      if (permission === undefined) {
        operations[label] = { ...extras, oauthScopes: scopes };
      } else {
        operations[label] =
          Object.keys(extras).length === 0
            ? permission
            : { ...extras, permission };
      }
    }
  }
  if (options.internal !== undefined) {
    for (const [label, entry] of Object.entries(options.internal)) {
      const existing = operations[label];
      if (existing !== undefined) {
        const left = isPermission(existing)
          ? { permission: existing.key, oauthScopes: [], enforcement: "kernel" }
          : {
              permission: existing.permission?.key ?? null,
              oauthScopes: existing.oauthScopes ?? [],
              enforcement: existing.enforcement ?? "kernel",
            };
        const right = isPermission(entry)
          ? { permission: entry.key, oauthScopes: [], enforcement: "kernel" }
          : {
              permission: entry.permission?.key ?? null,
              oauthScopes: entry.oauthScopes ?? [],
              enforcement: entry.enforcement ?? "kernel",
            };
        if (
          left.permission !== right.permission ||
          left.enforcement !== right.enforcement ||
          left.oauthScopes.join(",") !== right.oauthScopes.join(",")
        ) {
          throw new TypeError(
            `PermDock: internal operation "${label}" contradicts the OpenAPI document`,
          );
        }
        continue;
      }
      operations[label] = entry;
    }
  }
  return operationPermissions(
    operations,
    options.base === undefined ? {} : { base: options.base },
  );
}
