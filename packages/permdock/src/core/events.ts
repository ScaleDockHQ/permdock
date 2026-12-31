import type { LoadedApprovalPolicies } from "./approval-policies.ts";
import type { CustomGrant, CustomRoleLookup } from "./custom-roles.ts";
import type { Decision } from "./decision.ts";
import type { HeldSlot } from "./evaluate/state.ts";
import type { AuthEvent, DecisionEvent } from "./event-types.ts";
import type { DecisionSink } from "./interfaces.ts";
import type { Limits } from "./limits.ts";
import type { DecideOptions } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";
import type { RelationReader } from "./relations.ts";
import type { Actor, CustomRole, Membership, Subject } from "./subject.ts";
import type { Within } from "./tenancy.ts";
import type { TenantAuthenticationRules } from "./tenant-authentication.ts";

import { agentRunOf } from "./agent-run.ts";
import { readAppData } from "./app-data.ts";
import { compact } from "./compact.ts";
import { eventInstant } from "./event-time.ts";
import { freezeDeep } from "./freeze.ts";
import { getResource } from "./permission-registry.ts";
import { isThenable } from "./thenable.ts";
import { isoNow } from "./time.ts";
import { toWireDelegation } from "./wire-delegation.ts";
import { wireDenials } from "./wire-denial.ts";

export type ListenerMap = {
  decision: Set<(event: DecisionEvent) => void>;
  denied: Set<(event: DecisionEvent) => void>;
  approval: Set<(payload: unknown) => void>;
  auth: Set<(event: AuthEvent) => void>;
  error: Set<(error: unknown) => void>;
};

export function emitSafe(
  listeners: Set<(payload: unknown) => void>,
  payload: unknown,
  errors: ListenerMap,
): void {
  for (const listener of listeners) {
    try {
      listener(payload);
    } catch (error) {
      for (const handler of errors.error) {
        try {
          handler(error);
        } catch {
          // ignore
        }
      }
    }
  }
}

const TOOL_CALL_IDS = ["operation", "tool", "toolCallId", "runId"] as const;

/**
 * `DecideOptions.toolCall` as the event carries it: its own ids that are
 * non-empty strings of at most 256 characters, or `undefined` for none.
 */
function toolCallOf(value: unknown): DecisionEvent["toolCall"] {
  if (value === null || typeof value !== "object") {
    return undefined;
  }
  const ids: Record<string, string> = {};
  for (const key of TOOL_CALL_IDS) {
    const id: unknown = Object.hasOwn(value, key)
      ? Reflect.get(value, key)
      : undefined;
    if (typeof id === "string" && id !== "" && id.length <= 256) {
      ids[key] = id;
    }
  }
  return Object.keys(ids).length === 0 ? undefined : ids;
}

export function emptyListeners(): ListenerMap {
  return {
    decision: new Set(),
    denied: new Set(),
    approval: new Set(),
    auth: new Set(),
    error: new Set(),
  };
}

export type EvalEnv = {
  readonly emit: boolean;
  readonly simulated: boolean;
  readonly skipAlternatives: boolean;
  /**
   * The caller reads only `outcome` and drops the decision: no token, no
   * freeze, no alternatives. Never set where a decision leaves the instance.
   */
  readonly outcomeOnly?: boolean;
  /**
   * With `outcomeOnly`: still read the data a token would bind, so a call whose
   * data cannot be read throws as it does when the token is built.
   */
  readonly checkPayload?: boolean;
  readonly customRoles: readonly CustomRole[];
  readonly customGrants: readonly CustomGrant[];
  /**
   * The instance's custom roles indexed once; absent, lookups scan
   * `customRoles` and `customGrants`.
   */
  readonly customLookup?: CustomRoleLookup;
  /**
   * Where the instance keeps the held roles of its own subject. Its roles do
   * not depend on the clock, so one call computes them for the next.
   */
  readonly held?: HeldSlot;
  readonly listeners: ListenerMap;
  readonly sink: DecisionSink | undefined;
  /**
   * The `limits()` feature; without it a grant with a `limit` denies with
   * `limit-unavailable`.
   */
  readonly limits: Limits | undefined;
  readonly limitCache: Map<string, number>;
  readonly within: Within | undefined;
  /** Relation facts, read through the instance's per-request cache. */
  readonly relations?: RelationReader;
  /** Data-driven approval requirements, loaded with the instance. */
  readonly approvalPolicies?: LoadedApprovalPolicies;
  /** Each tenant's authentication rule, loaded with the instance. */
  readonly tenantAuthentication?: TenantAuthenticationRules;
};

function credentialRef(
  subject: Subject,
): NonNullable<DecisionEvent["subject"]["credential"]> | undefined {
  const value = subject.principal?.["credential"];
  if (value === null || typeof value !== "object") {
    return undefined;
  }
  // SAFETY: value is a non-null object checked above; both fields stay unknown until checked.
  const { id, kind } = value as {
    readonly id?: unknown;
    readonly kind?: unknown;
  };
  return typeof id === "string" && (kind === "user" || kind === "service")
    ? { id, kind }
    : undefined;
}

/**
 * `context.supportSession` counts only next to the `support` actor
 * `subjectFromSupportSession` sets.
 */
type EventActor = NonNullable<DecisionEvent["subject"]["actor"]>;

/** The actor's id and kind, with its agent run when the run is well formed. */
function actorRef(actor: Actor): EventActor {
  const run = agentRunOf(actor.run);
  return run === undefined
    ? { id: actor.id, kind: actor.kind }
    : { id: actor.id, kind: actor.kind, run };
}

function supportSessionRef(
  subject: Subject,
): DecisionEvent["subject"]["supportSession"] {
  const value = subject.context["supportSession"];
  if (
    subject.actor?.kind !== "support" ||
    value === null ||
    typeof value !== "object" ||
    !("id" in value) ||
    typeof value.id !== "string" ||
    value.id === ""
  ) {
    return undefined;
  }
  return { id: value.id };
}

/**
 * The audit id of a row: its id column as text, or `undefined` when the row has
 * none or reading it throws, so an unreadable row never stops the event.
 */
function readId(data: unknown, field: string): string | undefined {
  if (data === null || typeof data !== "object") {
    return undefined;
  }
  try {
    const value: unknown = Reflect.get(data, field);
    // oxlint-disable-next-line typescript/no-base-to-string -- the audit id is the configured id column as text, whatever its type
    return value === undefined ? undefined : String(value);
  } catch {
    return undefined;
  }
}

export function isDecisionHeard(env: EvalEnv): boolean {
  return (
    env.sink !== undefined ||
    env.listeners.decision.size > 0 ||
    env.listeners.denied.size > 0 ||
    env.listeners.approval.size > 0
  );
}

function roundDurationMs(ms: number): number {
  return Math.max(0, Math.round(ms * 1000) / 1000);
}

export function finish(
  policy: Policy,
  subject: Subject,
  permission: Permission,
  data: unknown,
  decision: Decision,
  options: DecideOptions,
  env: EvalEnv,
  trusted: boolean,
  membership?: Membership,
  counts?: {
    readonly granted: number;
    readonly denied: number;
    readonly approvalRequired: number;
  },
  durationMs?: number,
): void {
  const heard =
    env.sink !== undefined ||
    env.listeners.decision.size > 0 ||
    (decision.outcome === "denied" && env.listeners.denied.size > 0) ||
    (decision.outcome === "approval-required" &&
      env.listeners.approval.size > 0);
  if (!env.emit || !heard) {
    return;
  }
  const resource = getResource(policy.permissions, permission.resource);
  const resourceId = readId(data, resource?.id ?? "id");
  // SAFETY: only the purpose array is checked; its items are not verified to be strings.
  const event: DecisionEvent = freezeDeep(
    compact<DecisionEvent>({
      type: "decision" as const,
      at: isoNow(),
      durationMs:
        durationMs === undefined ? undefined : roundDurationMs(durationMs),
      outcome: decision.outcome,
      permission: permission.key,
      scope: permission.scope,
      resource: compact<DecisionEvent["resource"]>({
        type: permission.resource,
        id: resourceId,
      }),
      subject: compact<DecisionEvent["subject"]>({
        principal:
          subject.principal === null
            ? null
            : compact<NonNullable<DecisionEvent["subject"]["principal"]>>({
                id: subject.principal.id,
                roles: subject.principal.roles ?? [],
                tenant: subject.principal.tenant,
              }),
        actor:
          subject.actor === undefined ? undefined : actorRef(subject.actor),
        delegation: toWireDelegation(subject.delegation),
        credential: credentialRef(subject),
        supportSession: supportSessionRef(subject),
      }),
      tenant: subject.principal?.tenant,
      membership:
        membership === undefined
          ? undefined
          : compact<NonNullable<DecisionEvent["membership"]>>({
              ...membership,
              expiresAt: eventInstant(membership.expiresAt),
            }),
      via: membership?.via ?? null,
      matched:
        decision.outcome === "granted"
          ? compact({
              role: decision.matched.role,
              permission: decision.matched.permission,
              name: decision.matched.name,
              meta: decision.matched.meta,
              to: decision.matched.to,
              hosted: decision.matched.hosted,
              breakGlass: decision.matched.breakGlass,
            })
          : decision.outcome === "approval-required"
            ? compact({
                role: decision.grant.role,
                permission: decision.grant.permission,
                name: decision.grant.name,
                meta: decision.grant.meta,
                to: decision.grant.to,
                hosted: decision.grant.hosted,
              })
            : undefined,
      obligations:
        decision.outcome === "granted" &&
        (decision.obligations?.length ?? 0) > 0
          ? decision.obligations
          : undefined,
      purpose:
        Array.isArray(subject.context["purpose"]) &&
        subject.context["purpose"].length > 0
          ? (subject.context["purpose"] as readonly string[])
          : undefined,
      reason:
        typeof subject.context["reason"] === "string" &&
        subject.context["reason"] !== ""
          ? subject.context["reason"]
          : undefined,
      audit:
        (resource?.audit !== undefined ||
          (membership?.via !== undefined &&
            policy.index.advisorKinds.has(membership.via))) &&
        decision.outcome === "granted" &&
        resourceId !== undefined
          ? ("read" as const)
          : undefined,
      denials:
        decision.outcome === "denied"
          ? wireDenials(decision.denials)
          : undefined,
      alternatives:
        decision.outcome === "denied"
          ? decision.alternatives.map((leaf) => leaf.key)
          : undefined,
      token:
        decision.outcome === "granted" ||
        decision.outcome === "approval-required"
          ? decision.token
          : undefined,
      trusted,
      call: options.call ?? "decide",
      adapter: options.adapter,
      model: options.model === "" ? undefined : options.model,
      untrusted: options.untrusted === true ? true : undefined,
      toolCall: toolCallOf(options.toolCall),
      counts,
      x:
        options.x === undefined ? undefined : readAppData(undefined, options.x),
    }),
  );
  // SAFETY: emitSafe passes these listeners only the DecisionEvent built above.
  emitSafe(
    env.listeners.decision as unknown as Set<(payload: unknown) => void>,
    event,
    env.listeners,
  );
  if (decision.outcome === "denied") {
    // SAFETY: emitSafe passes these listeners only the DecisionEvent built above.
    emitSafe(
      env.listeners.denied as unknown as Set<(payload: unknown) => void>,
      event,
      env.listeners,
    );
  }
  if (decision.outcome === "approval-required") {
    emitSafe(env.listeners.approval, event, env.listeners);
  }
  if (env.sink !== undefined) {
    try {
      const written = env.sink.write([event]);
      if (isThenable(written)) {
        void written.catch((error: unknown) => {
          emitSafe(env.listeners.error, error, env.listeners);
        });
      }
    } catch (error) {
      emitSafe(env.listeners.error, error, env.listeners);
    }
  }
}
