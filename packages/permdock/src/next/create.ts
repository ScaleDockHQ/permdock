import type { ReactElement } from "react";

import {
  forbidden,
  notFound,
  unauthorized,
  unstable_rethrow,
} from "#next/navigation";
import * as nextCache from "next/cache.js";
import { cacheLife, cacheTag, io, refresh, updateTag } from "next/cache.js";
import { after } from "next/server.js";
import * as React from "react";
import { cache } from "react";

import type { PermissionCheck, PermissionState } from "../core/checks.ts";
import type { Decision } from "../core/decision.ts";
import type { Intent } from "../core/interfaces.ts";
import type { DecideOptions, PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Snapshot } from "../core/snapshot-types.ts";
import type { Principal, Subject } from "../core/subject.ts";
import type { SubmissionStore } from "../core/submission-store.ts";
import type {
  GetPermDockQuery,
  GetSnapshotQuery,
  NavigationStage,
  NextPermDock,
  NextPermDockOptions,
  NextSubjectInput,
  PermissionRequirementOptions,
  ServerPermissionState,
  NextPermDockProviderProps,
} from "./types.ts";

import { accessOutcome } from "../core/access-outcome.ts";
import { withApp } from "../core/app.ts";
import { buildInstance, resolveOrNull } from "../core/build-instance.ts";
import { permissionStates } from "../core/checks.ts";
import { compact } from "../core/compact.ts";
import { NO_GRANT } from "../core/decision.ts";
import { deferredSink } from "../core/deferred-sink.ts";
import { cacheLifeFor, snapshotTag } from "../core/snapshot-cache.ts";
import { memorySubmissionStore } from "../core/submission-store.ts";
import { wrapPermDock } from "../core/wrap.ts";
import { evaluationsHandler } from "../server/evaluations.ts";
import { protectActionOf } from "./action.ts";
import { renderClientProvider } from "./provider.tsx";
import { createSnapshotRegistry } from "./snapshot-memo.ts";

type GrantedDecision = Extract<Decision, { readonly outcome: "granted" }>;

function assertServerOnly(): void {
  // SAFETY: document is only compared with undefined, so runtimes without it read undefined.
  const globals = globalThis as typeof globalThis & {
    readonly document?: unknown;
  };
  if (globals.document !== undefined) {
    throw new TypeError(
      "permdock/next is server-only. Import hooks and Protected from permdock/react.",
    );
  }
}

/**
 * Awaits `prefetch()` or `navigation()` from `next/cache`. Next.js 16.3 has
 * neither, so they are read from the namespace at call time and never imported
 * by name.
 */
async function awaitStage(stage: NavigationStage): Promise<void> {
  const name = stage === "navigation" ? "navigation" : "prefetch";
  // SAFETY: the 16.5 types declare both functions; on Next.js 16.3 the namespace has neither.
  const stages = nextCache as Partial<
    Pick<typeof nextCache, "navigation" | "prefetch">
  >;
  const wait = stages[name];
  if (wait === undefined) {
    throw new TypeError(
      `PermDock: stage: '${stage}' awaits ${name}() from next/cache, which Next.js 16.4 added.`,
    );
  }
  try {
    await wait();
  } catch (error) {
    unstable_rethrow(error);
    throw new Error(
      `PermDock: stage: '${stage}' awaits ${name}() from next/cache, which needs cacheComponents and throws inside 'use cache', 'use cache: private', after() and generateStaticParams. Drop the stage there, or call getPermDock outside the cached scope.`,
      { cause: error },
    );
  }
}

/**
 * React's `cacheSignal()`: aborts when the render or cache fill that asked for
 * the instance ends. Read from the namespace, since React before 19.2 has none,
 * and `undefined` outside a Server Component render.
 */
function renderSignal(): AbortSignal | undefined {
  const read: unknown = Reflect.get(React, "cacheSignal");
  if (typeof read !== "function") {
    return undefined;
  }
  try {
    // SAFETY: React's cacheSignal takes no arguments and answers an AbortSignal or null.
    const signal: unknown = (read as () => unknown)();
    return signal instanceof AbortSignal ? signal : undefined;
  } catch {
    return undefined;
  }
}

type TaintObject = (message: string, object: object) => void;

/**
 * React's `experimental_taintObjectReference` when the bundled React has it
 * (Next.js with `experimental.taint`), else `undefined`.
 */
function taintOf(): TaintObject | undefined {
  const taint: unknown = Reflect.get(
    React,
    "experimental_taintObjectReference",
  );
  // SAFETY: React's taint function takes a message and the object to keep on the server.
  return typeof taint === "function" ? (taint as TaintObject) : undefined;
}

function keepOnServer(what: string, object: object): void {
  try {
    taintOf()?.(
      `PermDock: the ${what} stays on the server. Pass a snapshot to the client, not the instance.`,
      object,
    );
  } catch {
    // Tainting is a safeguard; a frozen or already tainted object must not stop a request.
  }
}

async function readTenant(
  tenant: NextPermDockOptions["tenant"],
): Promise<string | undefined> {
  if (tenant === undefined || typeof tenant === "string") {
    return tenant;
  }
  try {
    return await tenant();
  } catch (error) {
    unstable_rethrow(error);
    return undefined;
  }
}

/** False outside a request or prerender scope, where `after()` throws. */
function defer(task: Promise<unknown> | (() => unknown)): boolean {
  try {
    after(task);
    return true;
  } catch {
    return false;
  }
}

/** Read through `globalThis` so the entry loads on runtimes without `process`. */
function knownVersion(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined;
}

function isDevelopment(): boolean {
  const proc: unknown = Reflect.get(globalThis, "process");
  if (typeof proc !== "object" || proc === null) {
    return false;
  }
  const env: unknown = Reflect.get(proc, "env");
  return (
    typeof env === "object" &&
    env !== null &&
    Reflect.get(env, "NODE_ENV") === "development"
  );
}

/**
 * The snapshot with `subject.context` cut to the `allow` keys. Without a list
 * the context ships whole, as the instance holds it.
 */
function withContextAllowed(
  snapshot: Snapshot,
  allow: readonly string[] | undefined,
  warned: Set<string>,
): Snapshot {
  if (allow === undefined) {
    return snapshot;
  }
  const kept: Record<string, unknown> = {};
  const dropped: string[] = [];
  for (const [key, value] of Object.entries(snapshot.subject.context)) {
    if (allow.includes(key)) {
      kept[key] = value;
    } else {
      dropped.push(key);
    }
  }
  const fresh = dropped.filter((key) => !warned.has(key));
  if (fresh.length > 0 && isDevelopment()) {
    for (const key of fresh) {
      warned.add(key);
    }
    // oxlint-disable-next-line no-console -- one development hint per dropped key
    console.warn(
      `PermDock: the snapshot context drops ${fresh.join(", ")}; the context option names the keys the browser may receive.`,
    );
  }
  return { ...snapshot, subject: { ...snapshot.subject, context: kept } };
}
function wrapInstance<V extends PolicyVocabulary>(
  permdock: PermDock<V>,
  onDenied: NextPermDockOptions["onDenied"],
): PermDock<V> {
  if (onDenied === undefined) {
    return permdock;
  }
  return wrapPermDock(permdock, (inner) => ({
    // SAFETY: assert's instance and collection overloads share one implementation that takes either kind.
    assert: ((
      permission: Permission,
      data?: unknown,
      options?: DecideOptions,
    ) =>
      (
        inner.assert as (
          next: Permission,
          row?: unknown,
          nextOptions?: DecideOptions,
        ) => ReturnType<PermDock<V>["assert"]>
      )(
        permission,
        data,
        compact({ ...options, onDenied: options?.onDenied ?? onDenied }),
      )) as PermDock<V>["assert"],
  }));
}

export function createPermDock<
  TUser = NextSubjectInput,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: NextPermDockOptions<TUser>,
): NextPermDock<V> {
  const options = withApp(policy, given);
  assertServerOnly();
  keepOnServer("PermDock options", options);

  const sink =
    options.sink === undefined
      ? undefined
      : deferredSink(options.sink, defer, cache);

  const resolveSubject = cache((): Promise<TUser | Subject | null> =>
    resolveOrNull(() => options.subject(), unstable_rethrow),
  );

  const decorate = (permdock: PermDock<V>): PermDock<V> => {
    const traced =
      options.otel === undefined ? permdock : options.otel(permdock);
    const wrapped = options.wrap === undefined ? traced : options.wrap(traced);
    const instance = wrapInstance(wrapped, options.onDenied);
    keepOnServer("PermDock instance", instance);
    return instance;
  };

  const resolveFallbackTenant = cache((): Promise<string | undefined> =>
    readTenant(options.tenant),
  );

  const resolveVersion = cache(async (): Promise<number | undefined> => {
    const read = options.version;
    if (read === undefined) {
      return undefined;
    }
    try {
      return knownVersion(await read());
    } catch (error) {
      unstable_rethrow(error);
      return undefined;
    }
  });

  const instantiate = cache(
    async (
      tenantKey: string,
      intent: Intent,
      known: number | undefined,
    ): Promise<PermDock<V>> => {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      const user = await resolveSubject();
      // Decisions read the clock (membership and token expiry), so the instance
      // is created past a dynamic boundary; inside a cache scope this resolves at once.
      await io();
      const built = await buildInstance({
        policy,
        user,
        sources: options,
        scope: {
          tenant,
          sink,
          intent,
          version: known === undefined ? undefined : { known },
          signal: renderSignal(),
        },
        wrap: decorate,
      });
      return built.permdock;
    },
  );

  const getPermDock = async (
    query?: GetPermDockQuery,
  ): Promise<PermDock<V>> => {
    if (query?.stage !== undefined) {
      await awaitStage(query.stage);
    }
    const tenant = query?.tenant ?? (await resolveFallbackTenant());
    const intent = query?.intent ?? "read";
    const known =
      intent === "read" || intent === "database-write"
        ? (knownVersion(query?.version) ?? (await resolveVersion()))
        : undefined;
    return instantiate(tenant ?? "", intent, known);
  };

  const getPermission = async (
    permission: Permission,
    data?: unknown,
    query?: GetPermDockQuery,
  ): Promise<ServerPermissionState> => {
    try {
      const permdock = await getPermDock(query);
      // SAFETY: decide's instance and collection overloads share one implementation that takes either kind.
      const decision = (
        permdock.decide as (next: Permission, row?: unknown) => Decision
      )(permission, data);
      return {
        allowed: decision.outcome === "granted",
        status: "ready",
        decision,
      };
    } catch (error) {
      unstable_rethrow(error);
      return { allowed: false, status: "ready", decision: NO_GRANT };
    }
  };

  const getPermissions = async <K extends string>(
    checks: Readonly<Record<K, PermissionCheck>>,
    query?: GetPermDockQuery,
  ): Promise<Readonly<Record<K, PermissionState>>> => {
    let permdock: PermDock<V> | undefined;
    try {
      permdock = await getPermDock(query);
    } catch (error) {
      unstable_rethrow(error);
    }
    if (permdock === undefined) {
      return permissionStates((): Decision => NO_GRANT, checks);
    }
    // SAFETY: decide's instance and collection overloads share one implementation that takes either kind.
    const decide = permdock.decide as (
      next: Permission,
      row?: unknown,
    ) => Decision;
    return permissionStates(decide, checks);
  };

  let warnedShortLife = false;
  let warnedPrefetchDrop = false;
  let warnedUncachedProvider = false;
  let warnedDuplicate = false;
  const droppedContext = new Set<string>();
  const requestSnapshots = cache(() =>
    createSnapshotRegistry(isDevelopment(), (bytes) => {
      if (warnedDuplicate) {
        return;
      }
      warnedDuplicate = true;
      // oxlint-disable-next-line no-console -- one development hint per process for a snapshot serialised twice
      console.warn(
        `PermDock: one request carries an equal ${String(bytes)}-byte snapshot more than once. Pass nested providers the same snapshot promise, or leave the nested snapshot out.`,
      );
    }),
  );
  const getSnapshot = async (
    query: GetSnapshotQuery = {},
  ): Promise<Snapshot> => {
    const permdock = await getPermDock(
      compact({ tenant: query.tenant, version: query.version }),
    );
    // SAFETY: the build below resolves to a Snapshot, since no signer is passed.
    const snapshot = (await requestSnapshots().memo(
      {
        tenant: query.tenant,
        version: query.version,
        include: query.include,
        tenants: query.tenants,
        omitAssignable: query.omitAssignable,
        omitStatic: query.omitStatic,
        context: query.context,
      },
      () =>
        Promise.resolve(
          withContextAllowed(
            permdock.snapshot(
              compact({
                include: query.include,
                tenants: query.tenants,
                omitAssignable: query.omitAssignable,
                omitStatic: query.omitStatic,
              }),
            ),
            query.context,
            droppedContext,
          ),
        ),
    )) as Snapshot;
    const life = cacheLifeFor(snapshot, query.cacheLife);
    if (life.stale < 30 && !warnedPrefetchDrop && isDevelopment()) {
      warnedPrefetchDrop = true;
      // oxlint-disable-next-line no-console -- one development hint per process for a lifetime no prefetch carries
      console.warn(
        `PermDock: getSnapshot() caches for ${String(life.stale)} s; Next.js leaves a private entry under 30 s out of every prefetch, so the snapshot resolves at request time.`,
      );
    }
    if (life.stale < 300 && !warnedShortLife && isDevelopment()) {
      warnedShortLife = true;
      // oxlint-disable-next-line no-console -- one development hint per process for a short private lifetime
      console.warn(
        `PermDock: getSnapshot() caches for ${String(life.stale)} s; Next.js drops a private entry under 300 s from the App Shell prefetch.`,
      );
    }
    try {
      cacheLife(life);
      cacheTag(
        snapshotTag(permdock.subject.principal?.id),
        ...(query.tags ?? []),
      );
    } catch (error) {
      unstable_rethrow(error);
      throw new Error(
        "PermDock: getSnapshot() sets cacheLife() and cacheTag(), so call it inside a 'use cache: private' function with cacheComponents enabled.",
        { cause: error },
      );
    }
    return snapshot;
  };

  const requirePermission = async (
    permission: Permission,
    data?: unknown,
    requirement: PermissionRequirementOptions = {},
  ): Promise<GrantedDecision> => {
    const permdock = await getPermDock(
      compact({
        tenant: requirement.tenant,
        intent: requirement.intent,
        version: requirement.version,
        stage: requirement.stage,
      }),
    );
    const selected =
      requirement.within === undefined
        ? permdock
        : permdock.within(requirement.within.scope, requirement.within.id);
    // SAFETY: assert's instance and collection overloads share one implementation that takes either kind.
    const assert = selected.assert as (
      next: Permission,
      row?: unknown,
      nextOptions?: DecideOptions,
    ) => GrantedDecision;
    const handler = requirement.onDenied ?? options.onDenied;
    return assert(permission, data, {
      onDenied: (decision) => {
        handler?.(decision);
        if (decision.outcome === "granted") {
          return;
        }
        const invalid =
          decision.outcome === "denied" &&
          decision.denials.some((denial) => denial.reason === "validation");
        if (!invalid) {
          const outcome = accessOutcome(decision);
          const handle =
            outcome === "granted"
              ? undefined
              : (requirement.outcomes?.[outcome] ??
                options.outcomes?.[outcome]);
          if (typeof handle === "function") {
            handle(decision);
          }
        }
        if (decision.outcome !== "denied" || invalid) {
          return;
        }
        if ((requirement.interrupts ?? options.interrupts) === "not-found") {
          notFound();
        }
        if (permdock.subject.principal === null) {
          unauthorized();
        }
        forbidden();
      },
    });
  };

  const PermDockProvider = (props: NextPermDockProviderProps): ReactElement => {
    // A rejection reaches the client store as `server-only`, or with
    // `suspend` the nearest error boundary; Next.js interrupts keep working.
    if (props.snapshot === undefined && !warnedUncachedProvider) {
      warnedUncachedProvider = true;
      if (isDevelopment()) {
        // oxlint-disable-next-line no-console -- one development hint per process for an uncached provider
        console.warn(
          "PermDock: PermDockProvider without a snapshot prop resolves the subject outside any cache scope. Pass a snapshot from a 'use cache: private' loader around getSnapshot().",
        );
      }
    }
    const registry = requestSnapshots();
    const snapshotPromise: Promise<Snapshot | string> =
      props.snapshot ??
      registry.memo(
        {
          tenant: props.tenant,
          include: props.include,
          tenants: props.tenants,
          omitAssignable: props.omitAssignable,
          omitStatic: props.omitStatic,
          context: props.context,
        },
        () =>
          getPermDock(
            props.tenant === undefined ? undefined : { tenant: props.tenant },
          ).then((permdock) =>
            withContextAllowed(
              permdock.snapshot(
                compact({
                  include: props.include,
                  tenants: props.tenants,
                  omitAssignable: props.omitAssignable,
                  omitStatic: props.omitStatic,
                }),
              ),
              props.context,
              droppedContext,
            ),
          ),
      );
    registry.watch(snapshotPromise);
    const {
      snapshot: _snapshot,
      include: _include,
      tenants: _tenants,
      context: _context,
      omitAssignable: _omitAssignable,
      omitStatic: _omitStatic,
      ...rest
    } = props;
    return renderClientProvider({
      ...rest,
      snapshotPromise,
      endpoint: props.endpoint ?? options.endpoint ?? "/api/permdock",
    });
  };

  let submissions: SubmissionStore | undefined;

  const permdockHandler = (): ReturnType<typeof evaluationsHandler> =>
    evaluationsHandler(compact({ policy, getPermDock, store: options.store }));

  return {
    getPermDock,
    getPermission,
    getPermissions,
    getSnapshot,
    requirePermission,
    PermDockProvider,
    permdockHandler,
    protectAction: protectActionOf({
      policy,
      getPermDock,
      store: options.store,
      rethrow: unstable_rethrow,
      submissions: () => {
        submissions ??= options.submissions ?? memorySubmissionStore();
        return submissions;
      },
      updateTag,
      refresh,
    }),
  };
}
