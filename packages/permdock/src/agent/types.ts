import type { StepStore } from "../approvals/step-store.ts";
import type { ApprovalStore } from "../approvals/types.ts";
import type { Decision, DenialReason } from "../core/decision.ts";
import type { DecisionToolCall } from "../core/event-types.ts";
import type { InstanceOptions } from "../core/instance-options.ts";
import type { Operation } from "../core/operations.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { PolicyVocabulary } from "../core/policy-types.ts";
import type { RequestContext } from "../core/request-context.ts";
import type { AgentRun, Delegation, Subject } from "../core/subject.ts";
import type { Boundary } from "../core/validation.ts";
import type { PermDockWrap } from "../core/wrap.ts";
import type { OtelWrap } from "../otel/types.ts";
import type { AgentSource } from "./agent-source.ts";
import type { DeniedText } from "./denied-text.ts";
import type { StepUp } from "./step-up.ts";

/**
 * The part of an operation a tool decision reads; an `OperationMap` entry is
 * one.
 */
export type ToolBinding = Pick<Operation, "permission" | "data" | "results"> &
  Partial<Pick<Operation, "name" | "meta">>;

export type ToolMap = Readonly<Record<string, ToolBinding>>;

/**
 * Whether the run has read content from outside the application (a web page, an
 * email, a file a third party wrote): `true`, or a function of the run's
 * context read on every operation call. Anything but `false` counts as
 * untrusted, a throw included. The decision is then made with `untrusted:
 * true`, so an `ApprovalPolicy` with `untrusted: true` applies. The value comes
 * from the application's own run state, never from model output.
 */
export type UntrustedOption<TContext> =
  | boolean
  | ((context: TContext) => boolean | Promise<boolean>);

/** One operation call, as the `fingerprint` option reads it. */
export type AgentCall<TContext> = {
  /** The key in `operations`. */
  readonly operation: string;
  /** The arguments the model sent. */
  readonly input: unknown;
  /** The row the operation's `data` loaded; `undefined` without a loader. */
  readonly data: unknown;
  readonly context: TContext;
};

/** The `fingerprint` option of an agent adapter. */
export type AgentFingerprint<TContext> = (
  call: AgentCall<TContext>,
) => string | undefined | Promise<string | undefined>;

/**
 * The models an agent may call, by model id (`'openai/gpt-5'`), each bound to
 * the permission that grants it. An instance permission is decided on the row
 * `{ id }`.
 */
export type ModelMap = Readonly<Record<string, Permission>>;

/**
 * The options `permdock/ai-sdk`, `permdock/openai`, `permdock/claude-agent` and
 * `permdock/eve` share.
 */
export type AgentAdapterOptions<TContext, TUser = unknown> = InstanceOptions & {
  /** The user, or a full `Subject` (core then skips `policy.subject`). */
  readonly subject: (
    context: TContext,
  ) => TUser | Subject | Promise<TUser | Subject>;
  readonly actor?: (context: TContext) => unknown;
  readonly delegation?: (
    context: TContext,
  ) => Delegation | undefined | Promise<Delegation | undefined>;
  /**
   * The application's agents. With it, the run's actor is looked up by id on
   * every instance, whatever its kind: an agent that is unknown, not active or
   * owned by another principal is denied every decision, the run's delegation
   * is cut down to the record's template and its `models` list narrows the
   * model gate.
   */
  readonly agents?: AgentSource;
  /**
   * Who started the run and who continued it after an intervention, read from
   * the application's own run state on every instance, never from model output.
   * The subject must be `continuedBy` when it is set and `requestedBy`
   * otherwise, and with `agents` both must be allowed to run the agent;
   * anything else, a throw or a malformed run denies every decision. Decision
   * events then carry the pair as `subject.actor.run`. Ignored for a run
   * without an actor.
   */
  readonly run?: (
    context: TContext,
  ) => AgentRun | undefined | Promise<AgentRun | undefined>;
  readonly tenant?:
    | string
    | ((context: TContext) => string | undefined | Promise<string | undefined>);
  /**
   * The tools the agent may call, by tool name: the map `defineOperations`
   * returns.
   */
  readonly operations: ToolMap;
  /**
   * The model gate. Absent: the adapter never checks a model. Present: a model
   * id it does not name is denied.
   */
  readonly models?: ModelMap;
  /** Flags operation calls of a run that has read outside content. */
  readonly untrusted?: UntrustedOption<TContext>;
  /**
   * Binds an approval to more than the call. Its answer becomes the decision's
   * `fingerprint`: part of the approval token and recorded on the request, so
   * an approval given under one answer never resumes a call that answers
   * another. Read after the row loads, on every operation call. `undefined`
   * binds nothing more; a throw, or an answer that is not a non-empty string,
   * denies the call. The operation name is in the token without it.
   */
  readonly fingerprint?: AgentFingerprint<TContext>;
  readonly store?: ApprovalStore;
  /**
   * Tools `operations` does not name. `'deny'` (default) denies them. `'allow'`
   * leaves them to the runtime's own approval.
   */
  readonly unmapped?: "deny" | "allow";
  /**
   * Request values merged into `subject.context`, under `policy.context`. Only
   * values the server derived belong here, never model output.
   */
  readonly context?: (
    context: TContext,
  ) => RequestContext | undefined | Promise<RequestContext | undefined>;
  /** `(permdock) => withOtel(permdock, options)` from `permdock/otel`. */
  readonly otel?: OtelWrap;
  /**
   * Wraps each instance after `otel`; build it with `wrapPermDock` to cover
   * derived instances.
   */
  readonly wrap?: PermDockWrap;
  /** Replaces the denial reason or approval summary text; nothing else. */
  readonly deniedText?: DeniedText;
};

export type AgentKernelOptions<TContext, TUser = unknown> = InstanceOptions & {
  /** The user, or a full `Subject` (core then skips `policy.subject`). */
  readonly subject: (
    context: TContext,
  ) => TUser | Subject | Promise<TUser | Subject>;
  readonly actor?: (context: TContext) => unknown;
  readonly delegation?: (
    context: TContext,
  ) => Delegation | undefined | Promise<Delegation | undefined>;
  /** Looked up for the run's actor on every instance; see `AgentSource`. */
  readonly agents?: AgentSource;
  /** The run's requester and responder; see `AgentAdapterOptions.run`. */
  readonly run?: (
    context: TContext,
  ) => AgentRun | undefined | Promise<AgentRun | undefined>;
  readonly tenant?:
    | string
    | ((context: TContext) => string | undefined | Promise<string | undefined>);
  /**
   * The tools `decideTool` and `allowedToolNames` read; adapters that bind per
   * call omit it.
   */
  readonly tools?: ToolMap;
  /** Flags tool calls of a run that has read outside content. */
  readonly untrusted?: UntrustedOption<TContext>;
  /** Binds an approval to more than the call; see `AgentAdapterOptions`. */
  readonly fingerprint?: AgentFingerprint<TContext>;
  readonly store?: ApprovalStore;
  readonly adapter: string;
  /** Reported on validation errors of the loaded row. Defaults to `'tool-args'`. */
  readonly boundary?: Boundary;
  /** Wraps every instance: `otel`, then the adapter's `wrap`. */
  readonly wrap?: (instance: PermDock) => PermDock;
  /** Replaces the text of a denied or approval-required verdict; nothing else. */
  readonly deniedText?: DeniedText;
  /**
   * Sets `stepUp` on a denied verdict a sign-in or a role activation could
   * lift.
   */
  readonly stepUp?: boolean;
  /** Request values merged into `subject.context`, under `policy.context`. */
  readonly context?: (
    context: TContext,
  ) => RequestContext | undefined | Promise<RequestContext | undefined>;
};

/**
 * Why `check` decided nothing: the loader threw, found no row, or anything else
 * threw.
 */
export type CheckFailure = "load-failed" | "no-data" | "failed";

export type CheckResult<V extends PolicyVocabulary = PolicyVocabulary> =
  | {
      readonly ok: true;
      readonly permdock: PermDock<V>;
      readonly data: unknown;
      /** The decision before an approval resume. */
      readonly raw: Decision;
      /** `raw` after the approval resume; equal to `raw` under `simulate`. */
      readonly decision: Decision;
    }
  | {
      readonly ok: false;
      readonly failure: CheckFailure;
      /** Set when the instance was built before the failure. */
      readonly permdock?: PermDock<V>;
    };

export type CheckOptions = DecideToolOptions & {
  /** Decide with `call: 'simulate'` and skip the approval resume. */
  readonly simulate?: boolean;
  /**
   * The tool the call runs: an `agent` actor whose `tools` list omits it is
   * denied `agent-tool-not-delegated`.
   */
  readonly tool?: string;
  /**
   * Receives an error a loader, the instance or `decide` threw. The check still
   * fails closed; a sink that throws is ignored.
   */
  readonly onError?: (error: unknown) => void;
};

export type ToolVerdict =
  | {
      readonly outcome: "granted";
      readonly decision: Extract<Decision, { readonly outcome: "granted" }>;
      readonly permission: Permission;
      readonly data: unknown;
    }
  | {
      readonly outcome: "denied";
      readonly decision: Extract<
        Decision,
        { readonly outcome: "denied" }
      > | null;
      readonly permission: Permission | undefined;
      readonly reason: string;
      /**
       * What the user can do to lift the denial; set only by an adapter with
       * step-ups on (`permdock/ai-sdk` `stepUp`).
       */
      readonly stepUp?: StepUp;
    }
  | {
      readonly outcome: "approval-required";
      readonly decision: Extract<
        Decision,
        { readonly outcome: "approval-required" }
      >;
      readonly permission: Permission;
      readonly data: unknown;
      readonly token: string;
      readonly summary: string;
    };

/** One operation of an `OperationCatalog`. */
export type OperationCatalogEntry = {
  /** The key in `operations`. */
  readonly name: string;
  readonly permission: Permission;
  /**
   * `granted`: usable for some row. `approval-required`: every grant that
   * reaches it asks for an approval. `denied`: never usable by this subject.
   */
  readonly outcome: Decision["outcome"];
  /** Why the operation is not `granted`; absent when it is. */
  readonly reason?: DenialReason;
};

/**
 * Every operation of an adapter with what the subject can do with it, for a
 * client that shows a fixed tool list.
 */
export type OperationCatalog = {
  /** One entry per operation, in the order of the `operations` map. */
  readonly operations: readonly OperationCatalogEntry[];
  /**
   * Changes when a verdict, the order, the policy, the principal, the tenant,
   * the actor or the delegation changes; equal otherwise.
   */
  readonly fingerprint: string;
};

export type DecideToolOptions = {
  readonly resumeToken?: string;
  /**
   * The runtime's ids of the call, copied to the decision event as `toolCall`
   * next to the operation name. Never read when deciding.
   */
  readonly toolCall?: Pick<DecisionToolCall, "tool" | "toolCallId" | "runId">;
  /**
   * The step the call belongs to: its approval is spent once and a repeat of
   * the same step resumes again. See `resumeDecision`.
   */
  readonly step?: { readonly store: StepStore; readonly id: string };
  /**
   * Treat an existing pending record as a re-check of a call that already
   * asked: deny with `approval-pending` instead of asking again. For runtimes
   * that re-run the approval hook after a human answers and run the tool on
   * anything but a denial.
   */
  readonly denyPending?: boolean;
};
