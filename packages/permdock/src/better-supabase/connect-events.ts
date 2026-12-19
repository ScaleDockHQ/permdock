import type { InstanceCache } from "../core/instance-cache.ts";
import type { PermDockOptions } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { PrincipalSource } from "../core/principal-source.ts";
import type { Principal } from "../core/subject.ts";
import type { BetterSupabaseOnError } from "./report.ts";

import { permdockFor } from "./permdock-for.ts";
import { report } from "./report.ts";

/** Lifecycle actions better-supabase checks before Connect event operations. */
export const CONNECT_EVENT_ACTIONS = [
  "discover",
  "subscribe",
  "list",
  "reconcile",
  "unsubscribe",
] as const;

export type ConnectEventAction = (typeof CONNECT_EVENT_ACTIONS)[number];

/** Canonical operation names for Connect event subscription actions. */
export const CONNECT_EVENT_OPERATIONS: Readonly<
  Record<ConnectEventAction, string>
> = Object.freeze({
  discover: "connect.events.discover",
  subscribe: "connect.events.subscribe",
  list: "connect.events.list",
  reconcile: "connect.events.reconcile",
  unsubscribe: "connect.events.unsubscribe",
});

/**
 * Structural `ConnectEventAuthorizationInput` from better-supabase's
 * `createConnectEvents`.
 */
export type ConnectEventAuthorizationInput = {
  readonly action: ConnectEventAction;
  readonly tenantId: string;
  readonly connectorId?: string;
  readonly userId?: string;
  readonly subscriptionId?: string;
  readonly eventName?: string;
};

/**
 * Structural `ConnectEventAuthorizer` from better-supabase's
 * `createConnectEvents({ authorization })`.
 */
export type ConnectEventAuthorizer = {
  readonly authorize: (
    input: ConnectEventAuthorizationInput,
  ) => Promise<boolean>;
};

/** Maps each Connect event lifecycle action to a PermDock permission reference. */
export type ConnectEventPermissionMap = Readonly<
  Partial<Record<ConnectEventAction, Permission>>
>;

export type ConnectEventOperationBinding = {
  readonly action: ConnectEventAction;
  readonly permission: Permission;
};

export type ConnectEventAuthorizerOptions<
  V extends PolicyVocabulary = PolicyVocabulary,
> = {
  readonly policy: Policy<unknown, Principal, V>;
  /** Loads the caller's principal and memberships for the target tenant. */
  readonly principals: PrincipalSource;
  /**
   * PermDock permission required for each Connect event action. Unmapped
   * actions are denied.
   */
  readonly permissions: ConnectEventPermissionMap;
  /**
   * Resolves the verified principal id for a lifecycle call. Defaults to
   * `input.userId`; missing or empty ids deny.
   */
  readonly resolveUserId?: (
    input: ConnectEventAuthorizationInput,
  ) => string | undefined | Promise<string | undefined>;
  /**
   * Optional row loader for instance-scoped permissions (for example, loading a
   * subscription record by `input.subscriptionId` or connector by
   * `input.connectorId`). Returning `null` or `undefined` denies.
   */
  readonly row?: (input: ConnectEventAuthorizationInput) => unknown;
  /** Sources and sinks forwarded to each request-scoped PermDock instance. */
  readonly options?: Omit<
    PermDockOptions,
    "tenant" | "actor" | "delegation" | "session" | "expiresAt" | "principals"
  >;
  /** Optional process-wide instance cache. */
  readonly instances?: InstanceCache;
  /** Receives errors thrown while resolving permissions; the check still denies. */
  readonly onError?: BetterSupabaseOnError;
};

function permissionForAction(
  permissions: ConnectEventPermissionMap,
  action: ConnectEventAction,
): Permission | undefined {
  switch (action) {
    case "discover":
      return permissions.discover;
    case "subscribe":
      return permissions.subscribe;
    case "list":
      return permissions.list;
    case "reconcile":
      return permissions.reconcile;
    case "unsubscribe":
      return permissions.unsubscribe;
    default: {
      const unreachable: never = action;
      return unreachable;
    }
  }
}

/**
 * Turns a `ConnectEventPermissionMap` into operation-name bindings keyed by
 * `CONNECT_EVENT_OPERATIONS[action]` (`connect.events.discover`,
 * `connect.events.subscribe`, `connect.events.list`,
 * `connect.events.reconcile`, `connect.events.unsubscribe`).
 */
export function connectEventOperationMap(
  permissions: ConnectEventPermissionMap,
): Readonly<Record<string, ConnectEventOperationBinding>> {
  const entries: Record<string, ConnectEventOperationBinding> = {};
  for (const action of CONNECT_EVENT_ACTIONS) {
    const permission = permissionForAction(permissions, action);
    if (permission !== undefined) {
      entries[CONNECT_EVENT_OPERATIONS[action]] = Object.freeze({
        action,
        permission,
      });
    }
  }
  return Object.freeze(entries);
}

/**
 * Builds a `ConnectEventAuthorizer` for better-supabase's
 * `createConnectEvents({ authorization })`. Evaluates the mapped PermDock
 * permission in `input.tenantId` for the resolved principal, failing closed on
 * unmapped actions, missing user or tenant ids, tenant mismatches,
 * approval-required decisions or thrown errors.
 */
export function connectEventAuthorizer<
  V extends PolicyVocabulary = PolicyVocabulary,
>(options: ConnectEventAuthorizerOptions<V>): ConnectEventAuthorizer {
  const resolve = permdockFor({
    policy: options.policy,
    options: { ...options.options, principals: options.principals },
    ...(options.instances === undefined
      ? {}
      : { instances: options.instances }),
  });

  return Object.freeze({
    async authorize(input: ConnectEventAuthorizationInput): Promise<boolean> {
      let permission: Permission | undefined;
      let userId: string | undefined;
      try {
        if (input.tenantId === "") {
          return false;
        }
        permission = permissionForAction(options.permissions, input.action);
        if (permission === undefined) {
          return false;
        }
        userId =
          options.resolveUserId === undefined
            ? input.userId
            : await options.resolveUserId(input);
        if (typeof userId !== "string" || userId === "") {
          return false;
        }
        const principal = await options.principals.principal(userId, {
          tenant: input.tenantId,
        });
        if (principal === null) {
          return false;
        }
        const pd = await resolve({ principal, context: {} }, input.tenantId);
        if (options.row !== undefined) {
          const data = await options.row(input);
          if (data === null) {
            return false;
          }
          if (data !== undefined) {
            const decision = pd.decide(permission, data);
            return decision.outcome === "granted";
          }
        }
        if (permission.kind !== "collection") {
          return false;
        }
        // SAFETY: checked permission.kind === "collection" immediately above.
        const collectionPermission = permission as Permission<
          string,
          unknown,
          "collection"
        >;
        const decision = pd.decide(collectionPermission);
        return decision.outcome === "granted";
      } catch (error) {
        report(options.onError, error, {
          permission: permission?.key ?? null,
          tenant: input.tenantId,
        });
        return false;
      }
    },
  });
}
