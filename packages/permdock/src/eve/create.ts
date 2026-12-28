import type { AgentPermDock, AgentRuntime } from "../agent/create.ts";
import type {
  AgentAdapterOptions,
  ToolBinding,
  ToolVerdict,
} from "../agent/types.ts";
import type { ApprovalRequest } from "../approvals/types.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Principal } from "../core/subject.ts";

import {
  agentRuntime,
  boundedMap,
  isApprovalError,
  resolveApproval,
  withApp,
  compact,
} from "../agent/kit.ts";

/** Structural `SessionAuthContext` from `eve`. */
export type EvePrincipal = {
  readonly principalId: string;
  readonly principalType?: string;
  readonly authenticator?: string;
  readonly issuer?: string;
  readonly subject?: string;
  readonly attributes?: Readonly<Record<string, string | readonly string[]>>;
};

/** Structural `ApprovalContext` from `eve/tools/approval`. */
export type EveApprovalContext = {
  readonly session?: {
    readonly id?: string;
    readonly auth?: {
      readonly initiator?: EvePrincipal | null;
      readonly current?: EvePrincipal | null;
    };
    /** Set on a subagent's session: the session and call that opened it. */
    readonly parent?: {
      readonly sessionId: string;
      readonly rootSessionId: string;
      readonly callId: string;
    };
  };
  readonly callId?: string;
  readonly toolName: string;
  readonly toolInput?: unknown;
};

/** Structural `ApprovalResponseContext` from `eve/tools/approval`. */
export type EveResponseContext = {
  readonly request: {
    readonly callId: string;
    readonly interactionId: string;
    /** The caller of the turn that made the call; `null` when unauthenticated. */
    readonly principal: EvePrincipal | null;
    readonly toolName: string;
    readonly toolInput?: unknown;
  };
  /** Who answered and how; eve settles the request only on `allowed`. */
  readonly response: {
    readonly decision: "approve" | "deny";
    readonly principal: EvePrincipal;
  };
  /** Only the fields the adapter reads; eve passes the rest. */
  readonly session: {
    readonly id: string;
    readonly initiator?: EvePrincipal | null;
  };
};

/** What `subject`, `actor` and `tenant` receive. */
export type EveContext = Pick<EveApprovalContext, "session" | "callId">;

export type EveApprovers =
  | { readonly roles: readonly string[] }
  | ((responder: EvePrincipal, request: ApprovalRequest) => boolean);

export type EvePermDockOptions<TUser = unknown> = Omit<
  AgentAdapterOptions<EveContext, TUser>,
  "subject"
> & {
  /**
   * Defaults to `subjectFromEve`: the id and `roles` attribute of the turn's
   * caller, `auth.current`, or the initiator when the turn has none.
   */
  readonly subject?: (context: EveContext) => TUser | Promise<TUser>;
  readonly approvers?: EveApprovers;
};

/** Structural `SessionAuthContext` of the session that is subscribed. */
export type EveSubscriber = {
  readonly auth: EvePrincipal | null;
  readonly sessionId: string;
};

/** What a session asked `eve__subscribe` for, as `onSubscribe` sees it. */
export type EveSubscriptionRequest = {
  readonly channelName: string;
  readonly event: string;
  readonly input: Readonly<Record<string, unknown>>;
};

/** One delivery, as eve's `onEvent` sees it. */
export type EveChannelEvent = {
  readonly id: string;
  readonly name: string;
  readonly data: Readonly<Record<string, unknown>>;
};

/** The subscription a delivery belongs to. */
export type EveSubscription = EveSubscriptionRequest & { readonly id: string };

export type EveSubscriptionOptions = {
  /** Loads the row the permission is checked on from the subscription's `input`. */
  readonly data?: (input: Readonly<Record<string, unknown>>) => unknown;
  /**
   * Formats a delivery for a subscriber that still holds the grant; `null`
   * drops it.
   */
  readonly onEvent: (
    context: EveSubscriber & {
      readonly event: EveChannelEvent;
      readonly subscription: EveSubscription;
    },
  ) => string | null | Promise<string | null>;
};

/** `onSubscribe` and `onEvent` for a channel's `experimental.subscriptions`. */
export type EveSubscriptionPair = {
  readonly onSubscribe: (
    context: EveSubscriber & { readonly subscription: EveSubscriptionRequest },
  ) => Promise<void>;
  readonly onEvent: (
    context: EveSubscriber & {
      readonly event: EveChannelEvent;
      readonly subscription: EveSubscription;
    },
  ) => Promise<string | null>;
};

export type EveRequestResult =
  | "not-applicable"
  | "user-approval"
  | { readonly type: "denied"; readonly reason: string };

export type EveResponseResult =
  | { readonly status: "allowed" }
  | { readonly status: "rejected"; readonly reason: string };

/** An eve `ApprovalConfiguration`: pass it as a tool's `approval`. */
export type EveApprovalPair = {
  readonly request: (ctx: EveApprovalContext) => Promise<EveRequestResult>;
  readonly response: (ctx: EveResponseContext) => Promise<EveResponseResult>;
};

export type EvePermDock<V extends PolicyVocabulary = PolicyVocabulary> = Omit<
  AgentPermDock<EveContext, V>,
  "forInstance"
> & {
  /**
   * This adapter bound to `permdock`; see `AgentPermDock.forInstance`. A
   * responder is still mapped by `subject`, and a `subscriptionFor` pair of the
   * bound adapter checks that one instance for as long as it is used.
   */
  readonly forInstance: (permdock: PermDock) => EvePermDock<V>;
  readonly approval: EveApprovalPair;
  readonly approvalFor: (
    permission: Permission,
    data?: (input: unknown) => unknown,
  ) => EveApprovalPair;
  /**
   * Gates an eve channel's subscriptions on `permission`: `onSubscribe` throws
   * unless the subscriber is granted, and `onEvent` drops a delivery once the
   * grant is gone. eve captures `auth` when the session subscribes.
   */
  readonly subscriptionFor: (
    permission: Permission,
    options: EveSubscriptionOptions,
  ) => EveSubscriptionPair;
  readonly getPermDock: (ctx: EveContext) => Promise<PermDock<V>>;
};

const TOKENS_PER_PROCESS = 1000;

/** The tool name a subscription check is recorded and delegated under. */
const SUBSCRIBE_TOOL = "eve__subscribe";

export function rolesOf(principal: EvePrincipal | null | undefined): string[] {
  const roles = principal?.attributes?.["roles"];
  if (typeof roles === "string") {
    return [roles];
  }
  if (!Array.isArray(roles)) {
    return [];
  }
  return roles.filter((role): role is string => typeof role === "string");
}

/**
 * The caller of the turn: eve replaces `auth.current` when another caller sends
 * a follow-up, while `auth.initiator` stays the session's first caller.
 */
export function subjectFromEve(context: EveContext): unknown {
  const auth = context.session?.auth;
  const caller = auth?.current ?? auth?.initiator;
  if (caller === undefined || caller === null) {
    return null;
  }
  return { id: caller.principalId, roles: rolesOf(caller) };
}

export function actorFromEve(_context: EveContext): unknown {
  return { id: "eve:app", kind: "eve" };
}

function mapVerdict(verdict: ToolVerdict): EveRequestResult {
  if (verdict.outcome === "granted") {
    return "not-applicable";
  }
  if (verdict.outcome === "approval-required") {
    return "user-approval";
  }
  return { type: "denied", reason: verdict.reason };
}

function mayApprove(
  approvers: EveApprovers | undefined,
  responder: EvePrincipal,
  request: ApprovalRequest,
): boolean {
  if (approvers === undefined) {
    return true;
  }
  if (typeof approvers === "function") {
    return approvers(responder, request);
  }
  const held = new Set(rolesOf(responder));
  return approvers.roles.some((role) => held.has(role));
}

function callKey(sessionId: string | undefined, callId: string): string {
  return JSON.stringify([sessionId ?? null, callId]);
}

export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: EvePermDockOptions<TUser>,
): EvePermDock<V> {
  const options = withApp(policy, given);
  const store = options.store;
  const tokensByCall = boundedMap<string, string>(TOKENS_PER_PROCESS);
  // SAFETY: without options.subject, TUser is the { id, roles } user subjectFromEve builds, or null.
  const runtime = agentRuntime(
    policy,
    {
      ...options,
      subject:
        options.subject ??
        (subjectFromEve as (context: EveContext) => TUser | Promise<TUser>),
      actor: options.actor ?? actorFromEve,
    },
    "eve",
  );

  // The responder is mapped by the same `subject` as an initiator, so the
  // approver carries the memberships and tenant the grant's `by` checks. It is
  // another person than the caller, so it never comes from a bound instance.
  const approverOf = async (
    responder: EvePrincipal,
    sessionId: string,
  ): Promise<Principal | null> => {
    try {
      const permdock = await runtime.kernel.instance({
        session: {
          id: sessionId,
          auth: { initiator: responder, current: responder },
        },
      });
      return permdock.subject.principal ?? null;
    } catch {
      return null;
    }
  };

  const bind = ({
    agent,
    kernel,
    forInstance,
  }: AgentRuntime<EveContext, V>): EvePermDock<V> => {
    const pairFor = (
      bindingFor: (toolName: string) => ToolBinding | undefined,
    ): EveApprovalPair => {
      // eve re-runs `request` after a human answers and runs the tool on
      // anything but a denial, so a pending record for the same token is a
      // re-check that nobody approved.
      const request = async (
        ctx: EveApprovalContext,
      ): Promise<EveRequestResult> => {
        const binding = bindingFor(ctx.toolName);
        if (binding === undefined && options.unmapped === "allow") {
          return "not-applicable";
        }
        const toolCall = compact({
          toolCallId: ctx.callId,
          runId: ctx.session?.id,
        });
        const verdict =
          binding === undefined
            ? await kernel.decideTool(ctx.toolName, ctx.toolInput, ctx, {
                toolCall,
              })
            : await kernel.evaluate(binding, ctx.toolName, ctx.toolInput, ctx, {
                denyPending: true,
                toolCall,
              });
        if (
          verdict.outcome === "approval-required" &&
          ctx.callId !== undefined
        ) {
          tokensByCall.set(callKey(ctx.session?.id, ctx.callId), verdict.token);
        }
        return mapVerdict(verdict);
      };

      const tokenOf = (
        ctx: EveResponseContext,
      ): Promise<string | undefined> => {
        const cached = tokensByCall.get(
          callKey(ctx.session.id, ctx.request.callId),
        );
        if (cached !== undefined) {
          return Promise.resolve(cached);
        }
        const binding = bindingFor(ctx.request.toolName);
        if (binding === undefined) {
          return Promise.resolve(undefined);
        }
        const initiator = ctx.session.initiator ?? null;
        return kernel.tokenFor(
          binding,
          ctx.request.toolName,
          ctx.request.toolInput,
          {
            session: {
              id: ctx.session.id,
              auth: { initiator, current: ctx.request.principal },
            },
            callId: ctx.request.callId,
          },
        );
      };

      const response = async (
        ctx: EveResponseContext,
      ): Promise<EveResponseResult> => {
        const token = await tokenOf(ctx);
        if (token === undefined || store === undefined) {
          return { status: "rejected", reason: "approval-not-found" };
        }
        let current: ApprovalRequest | null;
        try {
          current = await store.get(token);
        } catch {
          current = null;
        }
        if (current === null) {
          return { status: "rejected", reason: "approval-not-found" };
        }
        const responder = ctx.response.principal;
        if (current.subject.actor?.id === responder.principalId) {
          return {
            status: "rejected",
            reason: "approver is the actor of this request",
          };
        }
        if (!mayApprove(options.approvers, responder, current)) {
          return { status: "rejected", reason: "approver is not eligible" };
        }
        const approver = await approverOf(responder, ctx.session.id);
        if (approver === null) {
          return { status: "rejected", reason: "approver is not eligible" };
        }
        try {
          await resolveApproval(store, token, {
            status:
              ctx.response.decision === "approve" ? "approved" : "rejected",
            by: { principal: approver, context: {} },
          });
          return { status: "allowed" };
        } catch (error) {
          if (isApprovalError(error)) {
            return { status: "rejected", reason: error.message };
          }
          return { status: "rejected", reason: "approval-not-found" };
        }
      };

      return { request, response };
    };

    const approval = pairFor((toolName) =>
      Object.hasOwn(options.operations, toolName)
        ? options.operations[toolName]
        : undefined,
    );

    const approvalFor = (
      permission: Permission,
      data?: (input: unknown) => unknown,
    ): EveApprovalPair => {
      const binding: ToolBinding = compact({ permission, data });
      return pairFor(() => binding);
    };

    const subscriptionFor = (
      permission: Permission,
      subscriptionOptions: EveSubscriptionOptions,
    ): EveSubscriptionPair => {
      const { data } = subscriptionOptions;
      // SAFETY: the binding receives the subscription input, a JSON object.
      const load = (input: unknown): unknown =>
        data?.(input as Readonly<Record<string, unknown>>);
      const binding: ToolBinding = compact({
        permission,
        data: data === undefined ? undefined : load,
      });
      // Subscribing has no approval path: anything but a grant denies.
      const verdictFor = (
        subscriber: EveSubscriber,
        input: Readonly<Record<string, unknown>>,
      ): Promise<ToolVerdict> => {
        if (subscriber.auth === null) {
          return Promise.resolve<ToolVerdict>({
            outcome: "denied",
            decision: null,
            permission,
            reason:
              "Denied: the subscribing session has no authenticated caller.",
          });
        }
        return kernel.evaluate(
          binding,
          SUBSCRIBE_TOOL,
          input,
          {
            session: {
              id: subscriber.sessionId,
              auth: { initiator: subscriber.auth, current: subscriber.auth },
            },
          },
          { denyPending: true },
        );
      };
      return Object.freeze({
        onSubscribe: async (context) => {
          const verdict = await verdictFor(context, context.subscription.input);
          if (verdict.outcome === "granted") {
            return;
          }
          throw new Error(
            verdict.outcome === "denied" ? verdict.reason : verdict.summary,
          );
        },
        onEvent: async (context) => {
          const verdict = await verdictFor(context, context.subscription.input);
          return verdict.outcome === "granted"
            ? subscriptionOptions.onEvent(context)
            : null;
        },
      });
    };

    return Object.freeze({
      ...agent,
      approval,
      approvalFor,
      subscriptionFor,
      forInstance: (permdock: PermDock) => bind(forInstance(permdock)),
    });
  };

  return bind(runtime);
}
