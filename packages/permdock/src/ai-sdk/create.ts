import type { AgentPermDock, AgentRuntime } from "../agent/create.ts";
import type { StepUp } from "../agent/step-up.ts";
import type { AgentAdapterOptions, ToolVerdict } from "../agent/types.ts";
import type { StepStore } from "../approvals/step-store.ts";
import type { Decision } from "../core/decision.ts";
import type { PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Principal } from "../core/subject.ts";
import type {
  AiSdkOperationTool,
  AiSdkOperationTools,
} from "./operation-tools.ts";

import {
  agentRuntime,
  approvalTokenOf,
  CALL_OPERATION,
  memoryStepStore,
  withApp,
  compact,
  PermDockApprovalRequiredError,
  PermDockDeniedError,
  stepUpText,
} from "../agent/kit.ts";
import { operationRunners } from "./operation-tools.ts";

export type AiSdkContext = {
  readonly runtimeContext?: unknown;
  readonly permdockApproval?: string;
  /**
   * Names one `generate()` or `stream()` call: unique to it, and the same when
   * a durable runtime replays it. With it, the approval of a tool call is spent
   * once by that call, and a repeat of the same question inside it (a
   * `WorkflowAgent` asks twice on resume) is answered again. Set by the server
   * in `runtimeContext`, never from model output; a call under another id, or
   * none, is refused once the approval is spent.
   */
  readonly permdockStep?: string;
  readonly [key: string]: unknown;
};

export type AiSdkPermDockOptions<TUser = unknown> = AgentAdapterOptions<
  AiSdkContext,
  TUser
> & {
  /**
   * Turns a denial the user can lift into `user-approval`: a missing step-up
   * authentication, or a role the user is eligible to activate. The re-check
   * decides again and runs the tool only when granted. `at` is the page the
   * user signs in again at; `acr_values` and `max_age` are added.
   */
  readonly stepUp?: { readonly at?: string };
  /**
   * What `call_operation` runs, by operation name: each key is a key of
   * `operations`, each value the AI SDK tool for it. Set, the names
   * `search_operations`, `describe_operation` and `call_operation` are the
   * discovery tools `operationTools(context)` returns.
   */
  readonly operationTools?: Readonly<Record<string, AiSdkOperationTool>>;
  /**
   * Remembers which `permdockStep` spent an approval. Defaults to a
   * `memoryStepStore()` of this adapter, which covers one process; pass a
   * shared store when a run can replay on another instance.
   */
  readonly steps?: StepStore;
};

/**
 * What an AI SDK tool approval function may return; `undefined` is
 * `not-applicable`.
 */
export type ToolApprovalResult =
  | ToolApprovalStatus
  | undefined
  | "not-applicable"
  | "denied"
  | "user-approval"
  | { readonly type: "not-applicable" }
  | { readonly type: "approved"; readonly reason?: string }
  | { readonly type: "denied"; readonly reason?: string }
  | { readonly type: "user-approval"; readonly reason?: string };

/** An application's own tool approval function, in the AI SDK's generic form. */
export type AppToolApproval = (
  call: ToolApprovalCall,
) => ToolApprovalResult | PromiseLike<ToolApprovalResult>;

export type ToolApprovalStatus =
  | "approved"
  | { readonly type: "denied"; readonly reason: string }
  | {
      readonly type: "user-approval";
      readonly reason: string;
      readonly token: string;
    }
  | {
      readonly type: "user-approval";
      readonly reason: string;
      /**
       * What the user does before approving; there is no approval request in
       * the store.
       */
      readonly stepUp: StepUp;
    };

/** Structural `GenericToolApprovalFunction` options from `ai`. */
export type ToolApprovalCall = {
  readonly toolCall: {
    readonly toolName: string;
    readonly toolCallId?: string;
    readonly input?: unknown;
  };
  readonly messages?: readonly unknown[];
  readonly runtimeContext?: unknown;
};

/** Structural `ToolNeedsApprovalFunction` options from `ai`. */
export type NeedsApprovalOptions = {
  readonly toolCallId?: string;
  readonly messages?: readonly unknown[];
  readonly context?: unknown;
};

type CallParams = {
  readonly tools?: readonly { readonly name?: string }[];
  readonly toolChoice?: unknown;
};

/** The part of `LanguageModelV4` the model gate reads. */
type CallModel = { readonly modelId?: unknown };

/** Structural `LanguageModelMiddleware` (specification `v4`) from `ai`. */
export type LanguageModelMiddleware = {
  readonly specificationVersion: "v4";
  readonly transformParams: <TParams extends CallParams>(options: {
    readonly params: TParams;
    readonly model?: CallModel;
  }) => Promise<TParams>;
};

export type AiSdkPermDock<V extends PolicyVocabulary = PolicyVocabulary> = Omit<
  AgentPermDock<AiSdkContext, V>,
  "forInstance"
> & {
  /** This adapter bound to `permdock`; see `AgentPermDock.forInstance`. */
  readonly forInstance: (permdock: PermDock) => AiSdkPermDock<V>;
  readonly toolApproval: (
    call: ToolApprovalCall,
  ) => Promise<ToolApprovalStatus>;
  /**
   * PermDock's `toolApproval` followed by the application's own: `app` is asked
   * only for a call PermDock grants (or an unmapped tool under `unmapped:
   * 'allow'`), and its answer is returned as is, `undefined` included (not
   * applicable, as the AI SDK reads it). An answer that is not a tool approval
   * result denies. PermDock's denials and approval requests come first.
   */
  readonly composeToolApproval: (
    app: AppToolApproval,
  ) => (call: ToolApprovalCall) => Promise<ToolApprovalResult>;
  /**
   * Hides tools the subject in `context` can never use, before the model sees
   * them. With `models`, a call to a model the subject is not granted throws
   * `PermDockDeniedError` before the provider is called.
   */
  readonly capabilityMiddleware: (
    context: AiSdkContext,
  ) => LanguageModelMiddleware;
  /**
   * The `needsApproval` predicate of the one tool bound to `permission`. The AI
   * SDK passes the predicate no tool name, so a permission bound to several
   * tools is denied here; `toolApproval` decides those by tool name.
   */
  readonly needsApproval: (
    permission: Permission,
  ) => (input: unknown, options?: NeedsApprovalOptions) => Promise<boolean>;
  /**
   * `search_operations`, `describe_operation` and `call_operation` for the
   * subject in `context`, to spread into `tools`. The first two answer only the
   * operations that subject may use. `toolApproval` decides a `call_operation`
   * call as a direct call of the operation it names. Throws without the
   * `operationTools` option.
   */
  readonly operationTools: (context: AiSdkContext) => AiSdkOperationTools;
};

const APPROVAL_STATUSES: ReadonlySet<unknown> = new Set([
  "approved",
  "not-applicable",
  "denied",
  "user-approval",
]);

function isToolApprovalResult(value: unknown): value is ToolApprovalResult {
  if (value === undefined || APPROVAL_STATUSES.has(value)) {
    return true;
  }
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    APPROVAL_STATUSES.has(value.type) &&
    (!("reason" in value) ||
      value.reason === undefined ||
      typeof value.reason === "string")
  );
}

function contextOf(call: ToolApprovalCall): AiSdkContext {
  // SAFETY: an object; AiSdkContext's fields are unknown but permdockApproval, which is typeof-checked.
  const runtime =
    call.runtimeContext !== null && typeof call.runtimeContext === "object"
      ? (call.runtimeContext as AiSdkContext)
      : {};
  return compact<AiSdkContext>({
    ...runtime,
    runtimeContext: call.runtimeContext,
  });
}

/** The step id a run carries under the namespaced `permdockStep` key. */
function stepOf(context: AiSdkContext): string | undefined {
  const step = context.permdockStep;
  return typeof step === "string" && step !== "" ? step : undefined;
}

function toolContextOf(options: NeedsApprovalOptions): AiSdkContext {
  // SAFETY: an object; AiSdkContext's fields are unknown but permdockApproval, which is typeof-checked.
  const tool =
    options.context !== null && typeof options.context === "object"
      ? (options.context as AiSdkContext)
      : {};
  return compact<AiSdkContext>({ ...tool, toolContext: options.context });
}

/**
 * Whether `messages` already carry an approval request for `toolCallId`: the
 * SDK is re-checking a call a user approved, and treats any answer other than
 * `denied` as approval. The options carry no revalidation flag
 * (vercel/ai#25874).
 */
function isRecheck(messages: unknown, toolCallId: unknown): boolean {
  if (!Array.isArray(messages) || typeof toolCallId !== "string") {
    return false;
  }
  return messages.some((message: unknown) => {
    if (typeof message !== "object" || message === null) {
      return false;
    }
    // SAFETY: checked above to be a non-null object; role and content are only compared and tested.
    const { role, content } = message as {
      readonly role?: unknown;
      readonly content?: unknown;
    };
    // SAFETY: each part is checked to be a non-null object before its fields are compared.
    return (
      role === "assistant" &&
      Array.isArray(content) &&
      content.some(
        (part: unknown) =>
          typeof part === "object" &&
          part !== null &&
          (part as { readonly type?: unknown }).type ===
            "tool-approval-request" &&
          (part as { readonly toolCallId?: unknown }).toolCallId === toolCallId,
      )
    );
  });
}

function resourceOf(
  permission: Permission,
  data: unknown,
): { readonly type: string; readonly id?: string } {
  // SAFETY: read only from a non-null object; id is typeof-checked below.
  const id =
    typeof data === "object" && data !== null
      ? (data as { readonly id?: unknown }).id
      : undefined;
  return typeof id === "string" || typeof id === "number"
    ? { type: permission.resource, id: String(id) }
    : { type: permission.resource };
}

function deniedError(
  verdict: Extract<ToolVerdict, { readonly outcome: "denied" }>,
  permission: Permission,
  permdock: PermDock,
): PermDockDeniedError {
  return new PermDockDeniedError({
    decision: verdict.decision ?? {
      outcome: "denied",
      denials: [],
      alternatives: [],
    },
    permission: permission.key,
    scope: permission.scope,
    resource: { type: permission.resource },
    subject: permdock.subject,
    message: verdict.reason,
  });
}

function modelDenied(
  decision: Extract<Decision, { readonly outcome: "denied" }>,
  modelId: string,
  permission: Permission | undefined,
  permdock: PermDock,
): PermDockDeniedError {
  return new PermDockDeniedError({
    decision,
    permission: permission?.key ?? "model",
    scope: permission?.scope ?? "model",
    resource: { type: permission?.resource ?? "model", id: modelId },
    subject: permdock.subject,
    message: `Denied: model ${modelId} is not granted.`,
  });
}

export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: AiSdkPermDockOptions<TUser>,
): AiSdkPermDock<V> {
  const options = withApp(policy, given);
  const stepUp = options.stepUp;
  const runtime = agentRuntime(policy, options, "ai-sdk", {
    stepUp: stepUp !== undefined,
  });

  const byPermission = new Map<string, string[]>();
  for (const [name, binding] of Object.entries(options.operations)) {
    const names = byPermission.get(binding.permission.key);
    if (names === undefined) {
      byPermission.set(binding.permission.key, [name]);
    } else {
      names.push(name);
    }
  }
  const runners = operationRunners(options.operations, options.operationTools);
  const discovers = (toolName: string): boolean =>
    runners?.discovers(toolName) === true;
  const passes = (toolName: string): boolean =>
    options.unmapped === "allow" &&
    !Object.hasOwn(options.operations, toolName) &&
    !discovers(toolName);

  const steps = options.steps ?? memoryStepStore();

  const bind = ({
    agent,
    kernel,
    forInstance,
  }: AgentRuntime<AiSdkContext, V>): AiSdkPermDock<V> => {
    const decide = (
      toolName: string,
      args: unknown,
      context: AiSdkContext,
      sdk: { readonly tool?: string; readonly toolCallId: string | undefined },
    ): Promise<ToolVerdict> => {
      const run = stepOf(context);
      const toolCallId =
        typeof sdk.toolCallId === "string" && sdk.toolCallId !== ""
          ? sdk.toolCallId
          : undefined;
      return kernel.decideTool(
        toolName,
        args,
        context,
        compact({
          resumeToken: approvalTokenOf(context),
          toolCall: compact({ tool: sdk.tool, toolCallId, runId: run }),
          step:
            run === undefined || toolCallId === undefined
              ? undefined
              : { store: steps, id: JSON.stringify([run, toolCallId]) },
        }),
      );
    };

    const toolApproval = async (
      call: ToolApprovalCall,
    ): Promise<ToolApprovalStatus> => {
      let { toolName, input } = call.toolCall;
      if (passes(toolName)) {
        return "approved";
      }
      if (runners !== undefined && discovers(toolName)) {
        if (toolName !== CALL_OPERATION) {
          return "approved";
        }
        const named = await runners.resolve(input);
        if (!named.ok) {
          return { type: "denied", reason: named.message };
        }
        toolName = named.name;
        input = named.input;
      }
      const context = contextOf(call);
      const verdict = await decide(toolName, input, context, {
        tool: call.toolCall.toolName,
        toolCallId: call.toolCall.toolCallId,
      });
      if (verdict.outcome === "granted") {
        return "approved";
      }
      const recheck = isRecheck(call.messages, call.toolCall.toolCallId);
      if (verdict.outcome === "denied") {
        return verdict.stepUp !== undefined &&
          verdict.permission !== undefined &&
          !recheck
          ? {
              type: "user-approval",
              reason: stepUpText(
                verdict.stepUp,
                verdict.permission,
                stepUp?.at,
              ),
              stepUp: verdict.stepUp,
            }
          : { type: "denied", reason: verdict.reason };
      }
      if (recheck) {
        return {
          type: "denied",
          reason: `${verdict.summary} No approval is recorded for this call.`,
        };
      }
      return {
        type: "user-approval",
        reason: verdict.summary,
        token: verdict.token,
      };
    };

    const capabilityMiddleware = (
      context: AiSdkContext,
    ): LanguageModelMiddleware => ({
      specificationVersion: "v4",
      transformParams: async <TParams extends CallParams>({
        params,
        model,
      }: {
        readonly params: TParams;
        readonly model?: CallModel;
      }): Promise<TParams> => {
        if (options.models !== undefined) {
          const modelId =
            typeof model?.modelId === "string" ? model.modelId : "unknown";
          const decision = await agent.decideModel(modelId, context);
          if (decision.outcome !== "granted") {
            throw modelDenied(
              decision.outcome === "denied"
                ? decision
                : {
                    outcome: "denied",
                    denials: [{ role: null, reason: "approval" }],
                    alternatives: [],
                  },
              modelId,
              Object.hasOwn(options.models, modelId)
                ? options.models[modelId]
                : undefined,
              await kernel.instance(context),
            );
          }
        }
        if (params.tools === undefined) {
          return params;
        }
        const allowed = await kernel.allowedToolNames(context, {
          eligible: stepUp !== undefined,
        });
        const keeps = (name: unknown): boolean =>
          typeof name === "string" &&
          (allowed.has(name) || passes(name) || discovers(name));
        const tools = params.tools.filter((tool) => keeps(tool.name));
        // SAFETY: every read is optional and compared, so any other toolChoice leaves forcedAway false.
        const choice = params.toolChoice as
          | { readonly type?: unknown; readonly toolName?: unknown }
          | undefined;
        const forcedAway = choice?.type === "tool" && !keeps(choice.toolName);
        return {
          ...params,
          tools,
          ...(forcedAway ? { toolChoice: { type: "none" } } : {}),
        };
      },
    });

    const needsApproval =
      (permission: Permission) =>
      async (
        input: unknown,
        needsOptions: NeedsApprovalOptions = {},
      ): Promise<boolean> => {
        const context = toolContextOf(needsOptions);
        // The SDK passes needsApproval no tool name, and the messages of a first
        // check do not hold the call, so only a single binding names the tool.
        const [toolName, ...others] = byPermission.get(permission.key) ?? [];
        if (toolName === undefined || others.length > 0) {
          throw deniedError(
            {
              outcome: "denied",
              decision: null,
              permission,
              reason:
                toolName === undefined
                  ? `${permission.key} is not bound to a tool.`
                  : `${permission.key} is bound to the tools ${[toolName, ...others].join(", ")}, and needsApproval is not told which one is called. Use toolApproval, which decides by tool name.`,
            },
            permission,
            await kernel.instance(context),
          );
        }
        const verdict = await decide(toolName, input, context, {
          toolCallId: needsOptions.toolCallId,
        });
        if (verdict.outcome === "granted") {
          return false;
        }
        const recheck = isRecheck(
          needsOptions.messages,
          needsOptions.toolCallId,
        );
        if (verdict.outcome === "denied") {
          if (verdict.stepUp !== undefined && !recheck) {
            return true;
          }
          throw deniedError(
            verdict,
            permission,
            await kernel.instance(context),
          );
        }
        if (recheck) {
          throw new PermDockApprovalRequiredError({
            decision: verdict.decision,
            permission: permission.key,
            scope: permission.scope,
            resource: resourceOf(permission, verdict.data),
            message: `${verdict.summary} No approval is recorded for this call.`,
          });
        }
        return true;
      };

    const composeToolApproval =
      (app: AppToolApproval) =>
      async (call: ToolApprovalCall): Promise<ToolApprovalResult> => {
        const verdict = await toolApproval(call);
        if (verdict !== "approved") {
          return verdict;
        }
        const answer: unknown = await app(call);
        return isToolApprovalResult(answer)
          ? answer
          : {
              type: "denied",
              reason: "The tool approval answer was not valid.",
            };
      };

    const operationTools = (context: AiSdkContext): AiSdkOperationTools => {
      if (runners === undefined) {
        throw new TypeError(
          "permdock/ai-sdk: operationTools(context) needs the operationTools option.",
        );
      }
      return runners.tools(async () => {
        try {
          return await kernel.allowedToolNames(context, {
            eligible: stepUp !== undefined,
          });
        } catch {
          // A subject that cannot be built lists nothing; the model never reads the cause.
          return new Set<string>();
        }
      });
    };

    return Object.freeze({
      ...agent,
      toolApproval,
      composeToolApproval,
      capabilityMiddleware,
      needsApproval,
      operationTools,
      forInstance: (permdock: PermDock) => bind(forInstance(permdock)),
    });
  };

  return bind(runtime);
}
