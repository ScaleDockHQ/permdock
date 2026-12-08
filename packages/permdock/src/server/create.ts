import type { TenantOption, TenantScope } from "../core/adapter-context.ts";
import type { DecisionSink, Intent } from "../core/interfaces.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Snapshot } from "../core/snapshot-types.ts";
import type { Actor, Principal } from "../core/subject.ts";
import type { PdpPermDock } from "../pdp/types.ts";
import type { Connection, ConnectionOptions } from "./connection.ts";
import type {
  Built,
  Guard,
  Loader,
  OpenApiHooks,
  Protect,
  ProtectOptions,
  Resolved,
  ScopeGuard,
  ServerPermDock,
  ServerPermDockOptions,
  SnapshotQuery,
} from "./server-types.ts";

import { actorFrom, tenantScope } from "../core/adapter-context.ts";
import { resolveOrNull } from "../core/build-instance.ts";
import { listPermissions } from "../core/permission-registry.ts";
import { problemFor } from "./kernel-problems.ts";
import { InvalidSignatureError } from "./web-bot-auth.ts";

export { tenantScope };
export type { TenantOption, TenantScope };

import type { Report, RequestContext } from "../core/request-context.ts";
import type { RouteGuardDeps } from "./route-guard.ts";

import { withApp } from "../core/app.ts";
import { compact } from "../core/compact.ts";
import { deferredSink } from "../core/deferred-sink.ts";
import {
  buildReportingInstance,
  requestContext,
} from "../core/request-context.ts";
import { permissionList } from "./decide-set.ts";
import { evaluationsHandler } from "./evaluations.ts";
import { guardOn, routeScopes } from "./route-guard.ts";

export type { RequestContext };

async function resolveActor(
  request: Request,
  options: Pick<ServerPermDockOptions, "actor" | "webBotAuth">,
): Promise<Actor | undefined> {
  const verified =
    options.webBotAuth === undefined
      ? undefined
      : await options.webBotAuth.verify(request);
  return verified ?? actorFrom(options.actor, request);
}

const NO_TENANT = "\u0000";

/** The `sink` wrapped so `waitUntil` covers its writes and flushes. */
function keptAlive(options: {
  readonly sink?: DecisionSink;
  readonly waitUntil?: (task: Promise<unknown>) => void;
}): DecisionSink | undefined {
  const { sink, waitUntil } = options;
  if (sink === undefined || waitUntil === undefined) {
    return undefined;
  }
  return deferredSink(sink, (task) => {
    try {
      waitUntil(
        typeof task === "function" ? Promise.resolve().then(task) : task,
      );
      return true;
    } catch {
      return false;
    }
  });
}
const READ_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * The intent of an HTTP method: `read` for `GET`, `HEAD` and `OPTIONS` in any
 * letter case, `write` for every other method. The kernel applies it when its
 * `intent` option is absent or answers `undefined`. A route outside the kernel
 * passes the result as the `intent` of its own `getPermDock` call.
 */
export function intentFor(method: string): "read" | "write" {
  return READ_METHODS.has(method.toUpperCase()) ? "read" : "write";
}

/**
 * The Fetch factory behind every HTTP adapter. The subject and actor are
 * resolved once per `Request`; one instance is cached per `(Request, tenant)`,
 * so a global middleware and a later tenant-scoped `protect` never share a
 * tenant.
 */
export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: ServerPermDockOptions<TUser>,
): ServerPermDock<V> {
  const options = withApp(policy, given);
  const adapter = options.adapter ?? "server";
  const sink = keptAlive(options);
  const subjects = new WeakMap<Request, Promise<Resolved<TUser>>>();
  const instances = new WeakMap<Request, Map<string, Promise<Built<V>>>>();

  const freshSubject = async (request: Request): Promise<Resolved<TUser>> => {
    const actor = await resolveActor(request, options);
    const errors: unknown[] = [];
    const context = await requestContext(options.context, request, errors);
    const user = await resolveOrNull(() => options.subject(request));
    return { user, actor, context, errors };
  };

  const resolveSubject = (request: Request): Promise<Resolved<TUser>> => {
    const hit = subjects.get(request);
    if (hit !== undefined) {
      return hit;
    }
    const resolved = freshSubject(request);
    subjects.set(request, resolved);
    return resolved;
  };

  const reporters = new WeakMap<PermDock<V>, Report>();

  const intentOf = (request: Request): Intent => {
    let chosen: unknown;
    try {
      chosen = options.intent?.(request);
    } catch {
      return "write";
    }
    if (chosen === undefined) {
      return intentFor(request.method);
    }
    return chosen === "read" ? "read" : "write";
  };

  const instanceFor = async (
    { user, actor, context, errors }: Resolved<TUser>,
    tenant: string | undefined,
    intent: Intent,
  ): Promise<Built<V>> => {
    const built = await buildReportingInstance({
      policy,
      user,
      sources: options,
      scope: {
        tenant,
        actor,
        context,
        intent,
        ...(sink === undefined ? {} : { sink }),
      },
      errors,
      wrap: (created: PermDock<V>): PermDock<V> =>
        options.wrap === undefined ? created : options.wrap(created),
    });
    const remote =
      options.pdp === undefined
        ? undefined
        : await options.pdp(policy, user, built.options);
    reporters.set(built.permdock, built.report);
    return { permdock: built.permdock, remote, report: built.report };
  };

  const build = async (
    request: Request,
    scope?: TenantScope,
  ): Promise<Built<V>> => {
    const { tenant } = scope ?? (await tenantScope(options.tenant, request));
    let byTenant = instances.get(request);
    if (byTenant === undefined) {
      byTenant = new Map();
      instances.set(request, byTenant);
    }
    const key = tenant ?? NO_TENANT;
    const hit = byTenant.get(key);
    if (hit !== undefined) {
      return hit;
    }
    const built = (async (): Promise<Built<V>> =>
      instanceFor(await resolveSubject(request), tenant, intentOf(request)))();
    byTenant.set(key, built);
    return built;
  };

  const connection = async <T = unknown>(
    request: Request,
    connectionOptions: ConnectionOptions<T> = {},
    scope?: TenantScope,
  ): Promise<Connection> => {
    const { tenant } = scope ?? (await tenantScope(options.tenant, request));
    // Lazy: only apps that open connections bundle the revalidation loop.
    return (await import("./connection.ts")).openConnection<T>({
      open: async (): Promise<PermDock<V>> =>
        (await build(request, { tenant })).permdock,
      rebuild: async (): Promise<PermDock<V>> =>
        (await instanceFor(await freshSubject(request), tenant, "write"))
          .permdock,
      tenant,
      ...(options.revocations === undefined
        ? {}
        : { feed: options.revocations }),
      adapter,
      options: connectionOptions,
    });
  };

  const getPermDock = async (
    request: Request,
    scope?: TenantScope,
  ): Promise<PermDock<V>> => (await build(request, scope)).permdock;

  const getSnapshot = async (
    request: Request,
    query: SnapshotQuery = {},
  ): Promise<Snapshot> => {
    const instance = await getPermDock(
      request,
      query.tenant === undefined ? undefined : { tenant: query.tenant },
    );
    return instance.snapshot(
      compact({
        include: query.include,
        tenants: query.tenants,
        omitAssignable: query.omitAssignable,
        omitStatic: query.omitStatic,
      }),
    );
  };

  const deps: RouteGuardDeps = {
    // SAFETY: the guard reads the policy's resources and scopes, which do not depend on TUser or TPrincipal.
    policy: policy as unknown as Policy,
    options,
    adapter,
  };

  const protectRoute = <T = unknown>(
    permission: Permission | readonly Permission[] | null,
    data?: Loader<T>,
    protectOptions: ProtectOptions = {},
  ): ((
    request: Request,
    scope?: TenantScope,
  ) => Promise<Guard<T, V> | ScopeGuard<T, V>>) => {
    if (
      permission === null &&
      routeScopes(protectOptions.oauthScopes) === undefined &&
      options.operations === undefined
    ) {
      throw new TypeError(
        "PermDock: protect(null) needs oauthScopes, in its options or an operations entry",
      );
    }
    return async (request, scope) => {
      let instance: PermDock<V>;
      let remote: PdpPermDock | undefined;
      let report: Report;
      try {
        ({ permdock: instance, remote, report } = await build(request, scope));
      } catch (error) {
        if (error instanceof InvalidSignatureError) {
          return { ok: false, response: error.response };
        }
        throw error;
      }
      return guardOn<T, V>(
        deps,
        instance,
        remote,
        report,
        request,
        permission,
        data === undefined
          ? undefined
          : (): ReturnType<Loader<T>> => data(request),
        protectOptions,
      );
    };
  };

  // SAFETY: Protect's overloads only narrow the guard by whether permission is null, which protectRoute branches on.
  const protect = protectRoute as Protect<V, [scope?: TenantScope]>;

  const openapi: OpenApiHooks = {
    security: (permission, securityOptions) => {
      const list = permissionList(permission);
      return {
        security:
          securityOptions?.anyOf === true
            ? list.map((leaf) => ({ oauth2: [leaf.scope] }))
            : [{ oauth2: list.map((leaf) => leaf.scope) }],
        "x-permdock-permissions": list.map((leaf) => leaf.key),
      };
    },
    securitySchemes: () => {
      const scopes: Record<string, string> = {};
      for (const leaf of listPermissions(policy.permissions)) {
        scopes[leaf.scope] = leaf.meta.title ?? leaf.key;
      }
      return { oauth2: { type: "oauth2", flows: {}, scopes } };
    },
  };

  const permdockHandler = (
    scope?: (request: Request) => TenantScope | Promise<TenantScope>,
  ): ReturnType<typeof evaluationsHandler> =>
    evaluationsHandler(
      compact({
        policy,
        resolve:
          scope === undefined
            ? getPermDock
            : async (request: Request): Promise<PermDock<V>> =>
                getPermDock(request, await scope(request)),
        store: options.store,
        adapter,
      }),
    );

  return {
    getPermDock,
    getSnapshot,
    protect,
    protectOn: (instance, permission, load, protectOptions = {}, request) =>
      guardOn(
        deps,
        instance,
        undefined,
        reporters.get(instance) ?? ((): void => undefined),
        request,
        permission,
        load,
        protectOptions,
      ),
    connection,
    shareSubject: (from, to): void => {
      const resolved = subjects.get(from);
      if (resolved !== undefined && !subjects.has(to)) {
        subjects.set(to, resolved);
      }
    },
    problem: (decision, init) => problemFor(decision, init, options.approval),
    openapi,
    permdockHandler,
  };
}
