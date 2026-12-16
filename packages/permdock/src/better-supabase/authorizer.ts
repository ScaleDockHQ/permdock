import type {
  AuthorizationOutcome,
  AuthorizationRequest,
  AuthorizationResource,
  Authorizer,
  AuthorizerRuntime,
} from "better-supabase/contract";
import type { AuthzSubjectSeed } from "better-supabase/server";

import type { ApprovalStore } from "../approvals/types.ts";
import type { Decision } from "../core/decision.ts";
import type { InstanceCache } from "../core/instance-cache.ts";
import type { Intent, MembershipSource } from "../core/interfaces.ts";
import type { PermDock, PermDockOptions } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Principal } from "../core/subject.ts";
import type { WarmReport, Warmable } from "../core/warm.ts";
import type { PermDockFor } from "./permdock-for.ts";
import type { BetterSupabaseOnError } from "./report.ts";
import type { BetterSupabaseSubjectOptions } from "./subject.ts";
import type { AnyVersionCache } from "./version-cache.ts";

import { resumeDecision } from "../approvals/helpers.ts";
import { parseApprovalHeader } from "../core/approval-header.ts";
import { canonicalJson } from "../core/canonical-json.ts";
import { isRecord } from "../core/compact.ts";
import { findPermission, isPermission } from "../core/permission-registry.ts";
import { warmUp } from "../core/warm.ts";
import { resolverOf } from "./permdock-for.ts";
import { deniedMessage, report } from "./report.ts";

/**
 * The table operations better-supabase's `permissions: true` resolves through
 * `forOperation`.
 */
export type AuthorizerOperation =
  | "list"
  | "get"
  | "create"
  | "update"
  | "delete";

export type AuthorizerOptions<V extends PolicyVocabulary = PolicyVocabulary> = {
  readonly policy: Policy<unknown, Principal, V>;
  /**
   * The app's `permdockFor` resolver: `bsb.action`, `protectAction` and every
   * adapter that spreads `permdockFor.sources()` then share one instance per
   * subject and version. Each check calls it with better-supabase's runtime
   * `versions`. It holds `subject`, `memberships`, `version`, `versions`,
   * `instances` and `options`; passing one of those as well throws a
   * `TypeError`.
   */
  readonly permdockFor?: PermDockFor<V>;
  /**
   * How the verified claims map to a subject; the defaults of
   * `subjectFromBetterSupabase`.
   */
  readonly subject?: Omit<BetterSupabaseSubjectOptions, "apiKeys">;
  /**
   * The permission of each table operation, so a resource with `permissions:
   * true` is checked. Without it such a resource is refused.
   */
  readonly operations?: Readonly<
    Record<string, Partial<Record<AuthorizerOperation, Permission>>>
  >;
  /**
   * The membership source a stale or truncated token is re-read from, wrapped
   * in `claimsFirst(source, { onStale: 'reread', versions })`. `versions` is
   * the cache better-supabase passes at runtime (`createNext({ versions })`),
   * else the `versions` option.
   */
  readonly memberships?: MembershipSource | readonly MembershipSource[];
  /**
   * Reads the user's current authorization version, which `claimsFirst`
   * compares with the token's `authz_ver` claim; default the source's own
   * `version`. Pass `authzVersion({ query })` from `permdock/supabase`, which
   * reads `permdock_authz_version`, the table the token hook stamps `authz_ver`
   * from, when the membership source has no `version` of its own or reads
   * another one.
   */
  readonly version?: MembershipSource["version"];
  /**
   * The version cache for `memberships` when better-supabase passes none (a
   * server created without `versions`).
   */
  readonly versions?: AnyVersionCache;
  /**
   * The intent of one check. By default better-supabase's `context.intent`;
   * without it a batch (`evaluations`, list and row filtering) and an action
   * named `read`, `list` or `view` are `read`, so `claimsFirst` may answer from
   * the version cache, and every other check is `write` and reads the version
   * live. A write whose `context.enforcement` is `rls` is `database-write`: the
   * version comes from the cache and the policy refuses a write a stale
   * decision let through.
   */
  readonly intent?: (request: AuthorizationRequest<Permission>) => Intent;
  /**
   * The approval store an `approval-required` decision files its request in and
   * resumes from. The approval id the client sends (better-supabase's
   * `approval: { header }`) resumes one `evaluate` call; `evaluations` never
   * consumes it. Without a store, `approval-required` is returned as is.
   */
  readonly store?: ApprovalStore;
  /**
   * Shares instances across requests while the caller's authorization version
   * is unchanged: the `instanceCache()` the app's other adapters use.
   */
  readonly instances?: InstanceCache;
  /** Receives every error a check threw; the check still denies. */
  readonly onError?: BetterSupabaseOnError;
  /**
   * Sources and sinks for each instance. The subject, actor, tenant and intent
   * always come from the verified request.
   */
  readonly options?: Omit<
    PermDockOptions,
    "tenant" | "actor" | "delegation" | "session" | "expiresAt" | "intent"
  >;
};

const OPERATIONS: ReadonlySet<string> = new Set<AuthorizerOperation>([
  "list",
  "get",
  "create",
  "update",
  "delete",
]);

const READ_ACTIONS: ReadonlySet<string> = new Set(["read", "list", "view"]);

const denied = (reason: string): AuthorizationOutcome => ({
  outcome: "denied",
  reason,
});

function outcomeOf(decision: Decision, key: string): AuthorizationOutcome {
  switch (decision.outcome) {
    case "granted":
      return { outcome: "granted" };
    case "approval-required":
      return { outcome: "approval-required", approval: { id: decision.token } };
    case "denied":
      return denied(deniedMessage(key, decision));
    default: {
      const never: never = decision;
      return never;
    }
  }
}

/**
 * The row a check decides on. A write is `change`: a create checks the new
 * values, an update the stored row against the stored row with the new values
 * over it. Only a row better-supabase loaded itself, with no change, skips
 * schema validation.
 */
function dataOf(resource: AuthorizationResource): {
  readonly data: unknown;
  readonly trusted: boolean;
} {
  const { change } = resource;
  if (change !== undefined) {
    return change.current === undefined
      ? { data: change.next, trusted: false }
      : {
          data: {
            current: change.current,
            next: { ...change.current, ...change.next },
          },
          trusted: false,
        };
  }
  return { data: resource.properties, trusted: resource.source === "loaded" };
}

/**
 * The `act` level of the actor better-supabase names in `context.actor` on a
 * session whose own claims name none: the agent of an in-app AI run. A client
 * the token was issued to stays in the chain. `read_only` follows the actor's
 * `readOnly`, which better-supabase sends from 0.112.0; without it the policy
 * delegation to the actor is the only limit on writes.
 */
function actLevelOf(
  actor: NonNullable<AuthorizationRequest["context"]["actor"]>,
  claims: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  // SAFETY: the peer floor's type lacks both fields, so they are read as optional and unknown; readActor refuses a malformed one.
  const { kind, id, readOnly, tools } = actor as typeof actor & {
    readonly readOnly?: unknown;
    readonly tools?: unknown;
  };
  const client = claims["client_id"];
  return {
    sub: id,
    ...(kind === "oauth-client" ? {} : { kind }),
    ...(kind === "agent"
      ? {
          read_only: readOnly ?? false,
          ...(tools === undefined ? {} : { tools }),
        }
      : {}),
    ...(typeof client === "string" ? { act: { sub: client } } : {}),
  };
}

/**
 * The verified claims better-supabase passes in `subject.properties.claims`.
 * The subject is always the principal; the actor is the claims' own `act`
 * chain, else `context.actor`, which better-supabase's server sets and a model
 * cannot.
 */
function claimsOf(request: AuthorizationRequest<Permission>): unknown {
  const { subject, context } = request;
  if (subject.type !== "user") return undefined;
  const claims = subject.properties?.["claims"];
  if (!isRecord(claims)) return undefined;
  const { actor } = context;
  return actor === undefined ||
    claims["act"] !== undefined ||
    (actor.kind === "oauth-client" && actor.id === claims["client_id"])
    ? claims
    : { ...claims, act: actLevelOf(actor, claims) };
}

/**
 * What a bootstrap read for this user, from better-supabase's runtime `seed`:
 * used only when it names the claims' user, carries a version and covers
 * `tenant`: a seed restricted to another tenant is ignored.
 */
function seedOf(
  runtime: AuthorizerRuntime<AnyVersionCache> | undefined,
  claims: unknown,
  tenant: string | null,
): AuthzSubjectSeed | undefined {
  const seed = runtime?.seed;
  if (seed === undefined || !isRecord(claims)) {
    return undefined;
  }
  const { userId, version } = seed;
  return typeof userId === "string" &&
    userId !== "" &&
    userId === claims["sub"] &&
    typeof version === "number" &&
    Number.isSafeInteger(version) &&
    version >= 0 &&
    (seed.tenant ?? tenant) === tenant
    ? seed
    : undefined;
}

const tenantOf = (request: AuthorizationRequest<Permission>): string | null => {
  const { tenant } = request.context;
  return typeof tenant === "string" ? tenant : null;
};

const keyOf = (request: AuthorizationRequest<Permission>): string | null => {
  const action: unknown = request.action;
  if (typeof action === "string") return action;
  return isPermission(action) ? action.key : null;
};

/**
 * better-supabase's `authorizer` for PermDock: every resource, action, route
 * guard and MCP tool that declares a `permission` is decided with `decide`. The
 * subject is mapped from the verified claims with `subjectFromBetterSupabase`;
 * the request's `context.tenant` selects the active tenant only among the
 * memberships the claims hold. `context.actor` is the subject's actor when the
 * claims name none, so an in-app agent run needs a policy delegation to
 * `actor("agent")` and its approvals and decision events name the agent. A
 * caller without claims is anonymous, and a throw denies. With
 * better-supabase's runtime `memo`, the checks of one request scope share an
 * instance per claims, tenant and intent; with its `sessionKey` the session,
 * `sub`, `act` and `iat` stand for the claims. An `action` may be a key of the
 * policy, which is how better-supabase names a tool's permission, and
 * `context.untrusted: true` is `decide`'s `untrusted`.
 */
export function authorizer<V extends PolicyVocabulary = PolicyVocabulary>(
  options: AuthorizerOptions<V>,
): Authorizer<Permission, AnyVersionCache> & Warmable {
  const { operations, store } = options;
  /**
   * The permission a reference names: the leaf itself, or the policy's leaf for
   * a key. better-supabase sends the key for a tool, whose permission it reads
   * from the provider's operation table (`ai.tool.<name>`).
   */
  const permissionOf = (ref: unknown): Permission | undefined => {
    if (typeof ref !== "string") return isPermission(ref) ? ref : undefined;
    const found = findPermission(options.policy.permissions, ref);
    return found?.key === ref ? found : undefined;
  };
  const intentOf = (
    request: AuthorizationRequest<Permission>,
    batch: boolean,
  ): Intent => {
    if (options.intent !== undefined) return options.intent(request);
    const { intent, enforcement } = request.context;
    const base = ((): Intent => {
      if (intent === "read" || intent === "write") return intent;
      if (batch) return "read";
      const action = permissionOf(request.action);
      return action !== undefined && READ_ACTIONS.has(action.action)
        ? "read"
        : "write";
    })();
    // RLS checks the write again on current data in its own statement, so the
    // version may come from the cache. `definer` and an unset value stay live.
    return base === "write" && enforcement === "rls" ? "database-write" : base;
  };
  const resolve = resolverOf(options, "authorizer");
  const instanceFor = (
    claims: unknown,
    tenant: string | null,
    intent: Intent,
    runtime: AuthorizerRuntime<AnyVersionCache> | undefined,
  ): Promise<PermDock<V>> => {
    const seed = seedOf(runtime, claims, tenant);
    return resolve(
      claims === undefined
        ? null
        : seed === undefined
          ? { kind: "user", claims }
          : {
              session: { kind: "user", claims },
              tenant,
              authzVersion: seed.version,
              subject: seed.subject,
              subjectTenant: seed.tenant,
            },
      { tenant, intent },
      runtime?.versions,
    );
  };
  /**
   * The canonical text of a claims object, kept for one request scope (the
   * runtime memo) or one batch, so a scope that checks the same claims object
   * again does not serialise its memberships again. Never kept across scopes.
   */
  const claimsTexts = new WeakMap<object, Map<object, string>>();
  const claimsText = (claims: unknown, scope: object | undefined): string => {
    if (scope === undefined || !isRecord(claims)) {
      return canonicalJson(claims ?? null);
    }
    let texts = claimsTexts.get(scope);
    if (texts === undefined) {
      texts = new Map();
      claimsTexts.set(scope, texts);
    }
    let text = texts.get(claims);
    if (text === undefined) {
      text = canonicalJson(claims);
      texts.set(claims, text);
    }
    return text;
  };
  const scoped = (
    claims: unknown,
    tenant: string | null,
    intent: Intent,
    runtime: AuthorizerRuntime<AnyVersionCache> | undefined,
    batch?: Map<string, Promise<PermDock<V>>>,
  ): Promise<PermDock<V>> => {
    // better-supabase 0.100 names the verified session (user, Auth session and
    // authorization version); earlier releases and callers without a session
    // snapshot send none, and the whole claims are the key. The session does
    // not name the token or the actor, so the claims' `sub`, `act` and `iat`
    // stay in the key, and a request without claims never reads an instance
    // built for the session (docs/decisions/0064).
    const session = runtime?.sessionKey;
    const who =
      typeof session === "string" && session !== "" && isRecord(claims)
        ? `session:${canonicalJson([
            session,
            claims["sub"] ?? null,
            claims["act"] ?? null,
            claims["iat"] ?? null,
          ])}`
        : claimsText(claims, runtime?.memo ?? batch);
    const key = `permdock:authorizer:[${who},${canonicalJson(tenant)},${canonicalJson(intent)}]`;
    const build = (): Promise<PermDock<V>> =>
      instanceFor(claims, tenant, intent, runtime);
    if (runtime?.memo !== undefined) return runtime.memo.once(key, build);
    if (batch === undefined) return build();
    const known = batch.get(key);
    if (known !== undefined) return known;
    const created = build();
    batch.set(key, created);
    return created;
  };
  const decideWith = async (
    permdock: PermDock<V>,
    request: AuthorizationRequest<Permission>,
    consume: boolean,
  ): Promise<AuthorizationOutcome> => {
    const action = permissionOf(request.action);
    if (action === undefined) return denied("Unknown permission.");
    const { data, trusted } = dataOf(request.resource);
    const untrusted = request.context.untrusted === true;
    const decision = permdock.decide(action, data, {
      trusted,
      adapter: "better-supabase",
      ...(untrusted ? { untrusted } : {}),
    });
    if (store === undefined || decision.outcome !== "approval-required") {
      return outcomeOf(decision, action.key);
    }
    const { id } = request.resource;
    const resumed = await resumeDecision({
      decision,
      permission: action,
      subject: permdock.subject,
      store,
      resource:
        id === undefined
          ? { type: action.resource }
          : { type: action.resource, id },
      adapter: "better-supabase",
      token: parseApprovalHeader(request.context.approval ?? null),
      consume,
    });
    return outcomeOf(resumed, action.key);
  };
  const failed = (
    error: unknown,
    request: AuthorizationRequest<Permission>,
  ): AuthorizationOutcome => {
    report(options.onError, error, {
      permission: keyOf(request),
      tenant: tenantOf(request),
    });
    return denied("The permission check failed.");
  };

  return Object.freeze({
    apiVersion: 1,
    name: "PermDock",
    warm: (): Promise<WarmReport> =>
      warmUp(options.policy, () =>
        resolve(null, { tenant: null, intent: "read" }),
      ),
    key(ref: Permission): string {
      const permission = permissionOf(ref);
      if (permission === undefined) {
        throw new TypeError("Not a PermDock permission");
      }
      return permission.key;
    },
    ...(operations === undefined
      ? {}
      : {
          forOperation(
            table: string,
            operation: string,
          ): Permission | undefined {
            if (!OPERATIONS.has(operation) || !Object.hasOwn(operations, table))
              return undefined;
            // SAFETY: OPERATIONS holds exactly the AuthorizerOperation names.
            return operations[table]?.[operation as AuthorizerOperation];
          },
        }),
    async evaluate(
      request: AuthorizationRequest<Permission>,
      runtime?: AuthorizerRuntime<AnyVersionCache>,
    ): Promise<AuthorizationOutcome> {
      try {
        return await decideWith(
          await scoped(
            claimsOf(request),
            tenantOf(request),
            intentOf(request, false),
            runtime,
          ),
          request,
          true,
        );
      } catch (error) {
        return failed(error, request);
      }
    },
    evaluations(
      requests: readonly AuthorizationRequest<Permission>[],
      runtime?: AuthorizerRuntime<AnyVersionCache>,
    ): Promise<readonly AuthorizationOutcome[]> {
      const batch = new Map<string, Promise<PermDock<V>>>();
      const shared = (
        request: AuthorizationRequest<Permission>,
      ): Promise<PermDock<V>> =>
        scoped(
          claimsOf(request),
          tenantOf(request),
          intentOf(request, true),
          runtime,
          batch,
        );
      return Promise.all(
        requests.map(async (request) => {
          try {
            return await decideWith(await shared(request), request, false);
          } catch (error) {
            return failed(error, request);
          }
        }),
      );
    },
  } satisfies Authorizer<Permission, AnyVersionCache> & Warmable);
}
