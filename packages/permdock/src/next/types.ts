import type { StandardSchemaV1 } from "@standard-schema/spec";
import type { ReactElement, ReactNode } from "react";

import type { ApprovalStore } from "../approvals/types.ts";
import type { AccessOutcome } from "../core/access-outcome.ts";
import type {
  ActionRefusalCode,
  ActionResult,
  ProtectedAction,
} from "../core/action-result.ts";
import type { PermissionCheck, PermissionState } from "../core/checks.ts";
import type { Decision, DenialReason } from "../core/decision.ts";
import type { DescribeMessages } from "../core/describe.ts";
import type { InstanceOptions } from "../core/instance-options.ts";
import type { Intent } from "../core/interfaces.ts";
import type { PermDock } from "../core/permdock.ts";
import type { RowData, UncheckedData } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { PolicyVocabulary } from "../core/policy-types.ts";
import type { CacheLifeForOptions } from "../core/snapshot-cache.ts";
import type { Snapshot, SnapshotTenants } from "../core/snapshot-types.ts";
import type { Subject } from "../core/subject.ts";
import type { SubmissionStore } from "../core/submission-store.ts";
import type { PermDockWrap } from "../core/wrap.ts";
import type { OtelWrap } from "../otel/types.ts";
import type { PermDockProviderProps } from "../react/types.ts";

// oxlint-disable-next-line anti-slop/no-unknown-type-aliases -- public alias; the resolver parses it
export type NextSubjectInput = unknown;

export type NextPermDockOptions<TUser = NextSubjectInput> = InstanceOptions & {
  /** The user, or a full `Subject` (core then skips `policy.subject`). */
  readonly subject: () => TUser | Subject | Promise<TUser | Subject>;
  readonly tenant?:
    | string
    | (() => string | undefined | Promise<string | undefined>);
  readonly onDenied?: (decision: Decision) => never | void;
  /**
   * What `requirePermission` does per `AccessOutcome`, after `onDenied` and
   * before the default interrupt: `{ anonymous: () => redirect("/login") }`.
   */
  readonly outcomes?: NextOutcomeHandlers;
  /**
   * What `requirePermission` throws for a denial. `'auth'` (default) calls
   * `unauthorized()` for an anonymous subject and `forbidden()` otherwise; both
   * need `experimental.authInterrupts` and throw a plain `Error` without it.
   * `'not-found'` calls `notFound()` for both, which needs no flag and does not
   * tell a caller that the page exists.
   */
  readonly interrupts?: NextInterrupts;
  readonly store?: ApprovalStore;
  /**
   * Where `protectAction` keeps `submission` keys; default a
   * `memorySubmissionStore()` per factory, which holds for one server only.
   */
  readonly submissions?: SubmissionStore;
  /** `(permdock) => withOtel(permdock, options)` from `permdock/otel`. */
  readonly otel?: OtelWrap;
  /**
   * Wraps each instance after `otel`; build it with `wrapPermDock` to cover
   * derived instances.
   */
  readonly wrap?: PermDockWrap;
  /**
   * Where `PermDockProvider` sends checks the snapshot cannot answer; default
   * `/api/permdock`. `false` is snapshot-only: no `permdockHandler` route, and
   * those checks are denied with reason `server-only`.
   */
  readonly endpoint?: string | false;
  /**
   * The principal's authorization version this request already read, such as
   * `bsb.bootstrap()`'s `authzVersion`. Called once per request; a read-intent
   * instance takes it as `version: { known }` and skips the version read. A
   * write-intent instance, `protectAction` included, reads the version live.
   * Anything but a non-negative integer, or a throw, reads it as usual.
   */
  readonly version?: () =>
    | number
    | null
    | undefined
    | Promise<number | null | undefined>;
};

export type GetPermDockQuery = {
  readonly tenant?: string;
  /**
   * Default `'read'`: with `claimsFirst(…, { versions })` the token may be
   * judged from the shared version cache, at most its `maxStaleMs` stale. Pass
   * `'write'` before a mutation outside `protectAction`, which always reads the
   * version live.
   */
  readonly intent?: Intent;
  /**
   * The known authorization version for this call, in place of the `version`
   * option. Read intent only.
   */
  readonly version?: number;
  /**
   * Awaits a navigation stage from `next/cache` before the subject is resolved:
   * `'prefetch'` awaits `prefetch()`, which keeps the check out of the App
   * Shell, and `'navigation'` awaits `navigation()`, which keeps it out of
   * every prefetch. Both need Next.js 16.4 with Cache Components, and both
   * throw inside `'use cache'`, `'use cache: private'`, `after()` and
   * `generateStaticParams`; `getPermDock` and `requirePermission` then throw,
   * and `getPermission` and `getPermissions` deny with `no-grant`.
   */
  readonly stage?: NavigationStage;
};

/** A navigation stage `getPermDock` waits for; see `GetPermDockQuery.stage`. */
export type NavigationStage = "prefetch" | "navigation";

export type GetSnapshotQuery = GetPermDockQuery & {
  readonly include?: readonly (
    | Permission
    | { readonly [key: string]: unknown }
  )[];
  readonly tenants?: SnapshotTenants;
  readonly omitAssignable?: boolean;
  /**
   * Replace the grants of declared roles with references into the generated
   * bundle; see `SnapshotOptions.omitStatic`.
   */
  readonly omitStatic?: boolean;
  /**
   * Tags added next to `snapshotTag(sub)`, such as the app's own organisation
   * tag.
   */
  readonly tags?: readonly string[];
  /**
   * The `subject.context` keys the snapshot ships to the browser. The context
   * goes to the client verbatim, so every other key is dropped, and in
   * development a warning names them.
   */
  readonly context?: readonly string[];
  /**
   * `cacheLifeFor` options; `{ capToToken: true }` caps the entry at the
   * token's expiry. Default 300 seconds.
   */
  readonly cacheLife?: CacheLifeForOptions;
};

/** The Next.js interrupt `requirePermission` answers a denial with. */
export type NextInterrupts = "auth" | "not-found";

/**
 * One handler per refusing `AccessOutcome`. A handler redirects or throws to
 * answer the refusal; one that returns leaves the default interrupt in place. A
 * boundary validation failure runs none.
 */
export type NextOutcomeHandlers = {
  readonly [O in Exclude<AccessOutcome, "granted">]?: (
    decision: Exclude<Decision, { readonly outcome: "granted" }>,
  ) => never | void;
};

export type PermissionRequirementOptions = GetPermDockQuery & {
  /**
   * Checks as `permdock.within(scope, id)`: one instance of a declared non-root
   * scope inside the active tenant, so a page guard such as
   * `requirePermission(permissions.invoice.read, undefined, { within: { scope:
   * 'legal_entity', id: entityId } })` is answered for an entity-only member.
   * Take `id` from the route, never trust it: the member's own memberships
   * decide. A scope the policy does not declare denies.
   */
  readonly within?: { readonly scope: string; readonly id: string };
  /** For this call, in place of the factory's `interrupts`. */
  readonly interrupts?: NextInterrupts;
  /**
   * Runs before the default interrupts; throw or redirect to replace them.
   * Defaults to the factory's `onDenied`.
   */
  readonly onDenied?: (decision: Decision) => never | void;
  /**
   * For this call, over the factory's `outcomes`, one outcome at a time: an
   * outcome this map leaves out keeps the factory's handler.
   */
  readonly outcomes?: NextOutcomeHandlers;
};

export type ServerPermissionState = {
  readonly allowed: boolean;
  readonly status: "ready";
  readonly decision: Decision;
};

export type NextPermDockProviderProps = NextPermDockProviderDisplay &
  (
    | {
        /**
         * The snapshot to hand to the client, usually from the app's `'use
         * cache: private'` loader around `getSnapshot`, so a prefetch carries
         * it. The loader decides what it includes.
         */
        readonly snapshot: Promise<Snapshot>;
        readonly include?: never;
        readonly tenants?: never;
        readonly omitAssignable?: never;
        readonly omitStatic?: never;
        readonly context?: never;
      }
    | {
        /** Without `snapshot`, the provider builds one outside any cache. */
        readonly snapshot?: undefined;
        readonly include?: readonly (
          | Permission
          | { readonly [key: string]: unknown }
        )[];
        readonly tenants?: SnapshotTenants;
        readonly omitAssignable?: boolean;
        readonly omitStatic?: boolean;
        /**
         * The `subject.context` keys the snapshot ships; see
         * `GetSnapshotQuery`.
         */
        readonly context?: readonly string[];
      }
  );

/**
 * Function props of the React provider: a Server Component cannot pass them to
 * the client, so `useRefreshOn` from `permdock/react` adds triggers instead.
 */
type ClientOnlyProp =
  | "fetch"
  | "verifier"
  | "onSnapshot"
  | "onClear"
  | "refreshOn";

type NextPermDockProviderDisplay = Omit<
  PermDockProviderProps,
  | "snapshot"
  | "snapshotPromise"
  | "children"
  | "defaults"
  | "messages"
  | ClientOnlyProp
> & {
  readonly children: ReactNode;
  readonly tenant?: string;
  /** Overrides the factory's `endpoint`; `false` is snapshot-only. */
  readonly endpoint?: string | false;
  /**
   * `"lazy"` renders the provider that loads the evaluator when a check needs
   * it (14.5 KB initial instead of 21 KB gzip); default `"eager"`.
   */
  readonly evaluator?: "eager" | "lazy";
  /**
   * Suspends permission readers until the snapshot streams in, instead of
   * answering `pending`.
   */
  readonly suspend?: boolean;
  /**
   * What every `<Protected>` below renders for a slot it leaves out. Nodes
   * only: a function cannot cross from a Server Component to the client.
   */
  readonly defaults?: {
    readonly pending?: ReactNode;
    readonly denied?: ReactNode;
    readonly approval?: ReactNode;
  };
  /** Localised text for `useDescribe()`; records only, for the same reason. */
  readonly messages?: Pick<DescribeMessages, "titles" | "separator"> & {
    readonly reasons?: Partial<Record<DenialReason, string>>;
  };
};

export type PermDockHandler = {
  readonly POST: (request: Request) => Promise<Response>;
  readonly GET: (request: Request) => Promise<Response>;
};

/** The schemas of the leading arguments, one per argument, in call order. */
export type ProtectActionArgSchemas<TArgs extends readonly unknown[]> = {
  readonly [K in keyof TArgs]: StandardSchemaV1<unknown, TArgs[K]>;
};

export type ProtectActionOptions<
  TInput,
  TRow,
  TArgs extends readonly unknown[] = readonly [],
> = {
  /** Validates the action's argument before anything else runs. */
  readonly input: StandardSchemaV1<unknown, TInput>;
  /**
   * Validates the arguments before `input`, one schema per argument. The action
   * is then called as `(...args, input, { approval }?)`.
   */
  readonly args?: ProtectActionArgSchemas<TArgs>;
  /** The row to decide on; `null` or `undefined` answers `404`. */
  readonly data?: (
    input: TInput,
    args: TArgs,
  ) => TRow | null | undefined | Promise<TRow | null | undefined>;
  /** The tenant to build the instance for; default the factory's `tenant`. */
  readonly tenant?: (input: TInput, args: TArgs) => string | undefined;
  /**
   * Cache tags to expire with `updateTag()` from `next/cache` once the handler
   * returned, so the caller's next read sees its own write. A throw answers
   * `500`; the handler has run by then.
   */
  readonly updateTags?: (input: TInput, args: TArgs) => readonly string[];
  /**
   * A key that names this submission, such as an id the form generated. A
   * second call with the same key, from the same principal for the same
   * permission and tenant, answers the first call's result without running the
   * handler, and `409` while the first still runs. A handler that throws
   * releases the key. Read after the decision; an anonymous subject or an empty
   * key runs as usual. The factory's `submissions` store holds the keys.
   */
  readonly submission?: (input: TInput, args: TArgs) => string | undefined;
  /**
   * `true` calls `refresh()` from `next/cache` once the handler returned, so
   * the client router renders the current page again without a tag. Default
   * `false`: Next.js refreshes only for the tags the action updates.
   */
  readonly refresh?: boolean;
};

export type ProtectedActionContext<
  TRow,
  V extends PolicyVocabulary,
  TArgs extends readonly unknown[] = readonly [],
> = {
  readonly permdock: PermDock<V>;
  readonly decision: Extract<Decision, { readonly outcome: "granted" }>;
  /** The loaded row; `undefined` without a `data` loader. */
  readonly data: TRow;
  /** The validated leading arguments; empty without `args`. */
  readonly args: TArgs;
};

export type ProtectedActionHandler<
  TInput,
  TRow,
  TResult,
  V extends PolicyVocabulary,
  TArgs extends readonly unknown[] = readonly [],
> = (
  input: TInput,
  context: ProtectedActionContext<TRow, V, TArgs>,
) => TResult | Promise<TResult>;

export type { ActionRefusalCode, ActionResult, ProtectedAction };

/** `(...args, input, { approval }?)`; `args` is empty without the option. */
export type ProtectedActionWithArgs<TArgs extends readonly unknown[], T> = (
  ...call: [
    ...{ readonly [K in keyof TArgs]: unknown },
    unknown,
    { readonly approval?: string }?,
  ]
) => Promise<ActionResult<T>>;

export type ProtectAction<V extends PolicyVocabulary> = <
  TInput,
  TRow = undefined,
  const TArgs extends readonly unknown[] = readonly [],
>(
  permission: Permission,
  options: ProtectActionOptions<TInput, TRow, TArgs>,
) => <TResult, TMapped = Awaited<TResult>>(
  handler: ProtectedActionHandler<TInput, TRow, TResult, V, TArgs>,
  hooks?: ProtectActionHooks<TRow, V, TArgs, Awaited<TResult>, TMapped>,
) => ProtectedActionWithArgs<TArgs, TMapped>;

/**
 * `after` runs once the handler returned, with the granted decision; a throw
 * answers `500`. `result` maps the handler's result to the returned value. Both
 * take the handler's result type, so they sit beside the handler.
 */
export type ProtectActionHooks<
  TRow,
  V extends PolicyVocabulary,
  TArgs extends readonly unknown[],
  TResult,
  TMapped,
> = {
  readonly after?: (
    decision: Extract<Decision, { readonly outcome: "granted" }>,
    context: ProtectedActionContext<TRow, V, TArgs> & {
      readonly result: TResult;
    },
  ) => void | Promise<void>;
  readonly result?: (
    result: TResult,
    context: ProtectedActionContext<TRow, V, TArgs>,
  ) => TMapped | Promise<TMapped>;
};

export type NextPermDock<V extends PolicyVocabulary = PolicyVocabulary> = {
  readonly getPermDock: (query?: GetPermDockQuery) => Promise<PermDock<V>>;
  /**
   * `{ allowed, status: 'ready', decision }`. Any failure to build the instance
   * denies; Next.js interrupts (`redirect()`, `notFound()`, request-time
   * bailouts) from `subject` or `tenant` pass through.
   */
  readonly getPermission: {
    <D>(
      permission: Permission,
      data?: UncheckedData<D>,
      query?: GetPermDockQuery,
    ): Promise<ServerPermissionState>;
    <P extends Permission>(
      permission: P,
      data?: RowData<P>,
      query?: GetPermDockQuery,
    ): Promise<ServerPermissionState>;
  };
  /**
   * One `{ allowed, outcome, reason? }` per named check, from one instance:
   * frozen plain JSON an island can return from `'use cache: private'`. A check
   * that throws denies its entry; an instance that cannot be built denies them
   * all.
   */
  readonly getPermissions: <K extends string>(
    checks: Readonly<Record<K, PermissionCheck>>,
    query?: GetPermDockQuery,
  ) => Promise<Readonly<Record<K, PermissionState>>>;
  /**
   * The session's snapshot for a `'use cache: private'` function the app owns:
   * calls `cacheLife(cacheLifeFor(snapshot, query.cacheLife))` and
   * `cacheTag(snapshotTag(sub), ...tags)` in that scope, and throws outside
   * one.
   */
  readonly getSnapshot: (query?: GetSnapshotQuery) => Promise<Snapshot>;
  /**
   * Resolves to the granted `Decision`. A denial first runs `onDenied` (the
   * call's, else the factory's), then the `outcomes` handler for its
   * `AccessOutcome`, then calls `unauthorized()` for an anonymous subject and
   * `forbidden()` otherwise (`experimental.authInterrupts`), or `notFound()`
   * for both with `interrupts: 'not-found'`; approval-required and boundary
   * validation throw as from `assert`.
   */
  readonly requirePermission: {
    <D>(
      permission: Permission,
      data?: UncheckedData<D>,
      options?: PermissionRequirementOptions,
    ): Promise<Extract<Decision, { readonly outcome: "granted" }>>;
    <P extends Permission>(
      permission: P,
      data?: RowData<P>,
      options?: PermissionRequirementOptions,
    ): Promise<Extract<Decision, { readonly outcome: "granted" }>>;
  };
  /**
   * Never awaits: passes an unawaited snapshot to the client provider, whose
   * hooks answer `pending` until it resolves, and suspend only with `suspend`.
   */
  readonly PermDockProvider: (props: NextPermDockProviderProps) => ReactElement;
  readonly permdockHandler: () => PermDockHandler;
  /**
   * Wraps a server action: validates `input`, loads `data`, decides, then runs
   * the handler. Resolves to `{ ok: true, value }` or `{ ok: false, problem }`
   * with RFC 9457 Problem Details; only Next.js interrupts throw.
   */
  readonly protectAction: ProtectAction<V>;
};
