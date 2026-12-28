import type { Decision } from "../core/decision.ts";
import type { DecideOptions, PermDock } from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Report } from "../core/request-context.ts";
import type {
  Actor,
  AgentRun,
  Delegation,
  Principal,
  Subject,
} from "../core/subject.ts";
import type { Boundary } from "../core/validation.ts";
import type { AgentRecord } from "./agent-source.ts";
import type {
  AgentCall,
  AgentKernelOptions,
  CheckOptions,
  CheckResult,
  DecideToolOptions,
  OperationCatalog,
  OperationCatalogEntry,
  ToolBinding,
  ToolVerdict,
  UntrustedOption,
} from "./types.ts";

import { resumeDecision, storedApprovalToken } from "../approvals/helpers.ts";
import { actorFrom, tenantScope } from "../core/adapter-context.ts";
import { agentRunOf, runPrincipal } from "../core/agent-run.ts";
import { withApp } from "../core/app.ts";
import { resolveOrNull } from "../core/build-instance.ts";
import { canonicalJson } from "../core/canonical-json.ts";
import { compact } from "../core/compact.ts";
import { actorMayCallTool } from "../core/delegation.ts";
import { freezeDeep } from "../core/freeze.ts";
import { decideInternalsOf } from "../core/internals.ts";
import { listingVerdictsOf } from "../core/listing-verdict.ts";
import { getPermDockSync } from "../core/permdock.ts";
import {
  buildReportingInstance,
  requestContext,
} from "../core/request-context.ts";
import { resourceRef } from "../core/resource-ref.ts";
import { sha256Digest } from "../core/sha256.ts";
import { anonymousSubject, isSubject } from "../core/subject.ts";
import { toWireDelegation } from "../core/wire-delegation.ts";
import {
  agentDelegation,
  loadAgent,
  mayRunAgent,
  NO_DELEGATION,
} from "./agent-source.ts";
import { refusalText } from "./denied-text.ts";
import { modelReason, thrownReason, unmappedReason } from "./reason.ts";
import { eligiblePreview, stepUpFor } from "./step-up.ts";

/**
 * The resume token an agent run carries under the namespaced `permdockApproval`
 * key.
 */
export function approvalTokenOf(context: unknown): string | undefined {
  if (context === null || typeof context !== "object") {
    return undefined;
  }
  // SAFETY: checked above to be a non-null object; the token is typeof-checked below.
  const token = (context as { readonly permdockApproval?: unknown })
    .permdockApproval;
  return typeof token === "string" && token !== "" ? token : undefined;
}

/**
 * Whether the adapter's `untrusted` option flags the call: anything but `false`
 * does, a throw and a rejection included.
 */
async function untrustedFrom<TContext>(
  option: UntrustedOption<TContext> | undefined,
  context: TContext,
): Promise<boolean> {
  if (typeof option !== "function") {
    return option !== undefined && option !== false;
  }
  try {
    return (await option(context)) !== false;
  } catch {
    return true;
  }
}

/**
 * The adapter's `fingerprint` option for one call: a non-empty string, or
 * `undefined` for none. Anything else throws, which the caller turns into a
 * denial.
 */
async function fingerprintFrom<TContext>(
  option: AgentKernelOptions<TContext>["fingerprint"],
  call: AgentCall<TContext>,
): Promise<string | undefined> {
  if (option === undefined) {
    return undefined;
  }
  const answer: unknown = await option(call);
  if (answer === undefined) {
    return undefined;
  }
  if (typeof answer !== "string" || answer === "") {
    throw new TypeError(
      "PermDock: the fingerprint option must answer a non-empty string or undefined",
    );
  }
  return answer;
}

/** `actor` carrying `run`; an actor's own `run` is never kept. */
function actorWithRun(
  actor: Actor | undefined,
  run: AgentRun | undefined,
): Actor | undefined {
  if (actor === undefined) {
    return undefined;
  }
  const { run: _own, ...rest } = actor;
  return run === undefined ? rest : { ...rest, run };
}

/** `subject` whose actor carries `run`, or no run when `run` is `undefined`. */
function withRun(subject: Subject, run: AgentRun | undefined): Subject {
  const actor = actorWithRun(subject.actor, run);
  return actor === undefined ? subject : { ...subject, actor };
}

/**
 * The adapter's `run` option for one context: the run, `undefined` for none, or
 * `null` for a throw, a rejection or a malformed answer, which denies.
 */
async function runFrom<TContext>(
  option: (
    context: TContext,
  ) => AgentRun | undefined | Promise<AgentRun | undefined>,
  context: TContext,
  errors: unknown[],
): Promise<AgentRun | null | undefined> {
  let answer: unknown;
  try {
    answer = await option(context);
  } catch (error) {
    errors.push(error);
    return null;
  }
  return answer === undefined ? undefined : (agentRunOf(answer) ?? null);
}

/** `subject` with `delegation` in place of its own; `undefined` removes it. */
function underDelegation(
  subject: Subject,
  delegation: Delegation | undefined,
): Subject {
  const { delegation: _own, ...rest } = subject;
  return delegation === undefined ? rest : { ...rest, delegation };
}

function runDecide(
  permdock: PermDock,
  permission: Permission,
  data: unknown,
  how: {
    readonly adapter: string;
    readonly boundary: Boundary;
    readonly call: "adapter" | "simulate";
    readonly operation?: NonNullable<DecideOptions["operation"]>;
    readonly args?: unknown;
    readonly untrusted?: true;
  },
): Decision {
  // SAFETY: decide's instance and collection overloads share one implementation that takes either kind.
  return (
    permdock.decide as (
      next: Permission,
      row?: unknown,
      decideOptions?: DecideOptions,
    ) => Decision
  )(permission, data, how);
}

export type AgentKernel<
  TContext,
  V extends PolicyVocabulary = PolicyVocabulary,
> = {
  /**
   * One instance per context object while a call is in flight; later calls
   * re-read the subject.
   */
  readonly instance: (context: TContext) => Promise<PermDock<V>>;
  readonly decideTool: (
    toolName: string,
    args: unknown,
    context: TContext,
    decideOptions?: DecideToolOptions,
  ) => Promise<ToolVerdict>;
  readonly evaluate: (
    binding: ToolBinding,
    toolName: string,
    args: unknown,
    context: TContext,
    decideOptions?: DecideToolOptions,
  ) => Promise<ToolVerdict>;
  /**
   * Builds the instance, loads and checks the row, decides and resumes an
   * approval. Never throws: a throwing loader, a missing row and any other
   * error come back as a failure, which denies.
   */
  readonly check: (
    binding: ToolBinding,
    args: unknown,
    context: TContext,
    checkOptions?: CheckOptions,
  ) => Promise<CheckResult<V>>;
  /**
   * The approval token a call of `toolName` would park under, without touching
   * the store.
   */
  readonly tokenFor: (
    binding: ToolBinding,
    toolName: string,
    args: unknown,
    context: TContext,
  ) => Promise<string | undefined>;
  /** Every tool in map order with its listing verdict; see `AgentPermDock`. */
  readonly operationCatalog: (context: TContext) => Promise<OperationCatalog>;
  /**
   * With `eligible`, also the tools an activation of an eligible role would
   * open; a listing hint.
   */
  readonly allowedToolNames: (
    context: TContext,
    listOptions?: { readonly eligible?: boolean },
  ) => Promise<ReadonlySet<string>>;
  /**
   * Sends `error` to the `on('error')` handlers of an instance this kernel
   * built.
   */
  readonly report: (permdock: PermDock<V> | undefined, error: unknown) => void;
  /**
   * The `AgentRecord` an instance this kernel built runs under; `undefined`
   * without `agents`, for another actor kind and for an agent that is denied.
   */
  readonly agentOf: (permdock: PermDock<V>) => AgentRecord | undefined;
  /**
   * The kernel bound to `permdock`: every call decides on that instance and the
   * `subject`, `actor`, `delegation`, `tenant`, `context`, `run` and `agents`
   * options do not run. An instance that was not built from this kernel's
   * policy is replaced by one without a subject, which denies.
   */
  readonly forInstance: (permdock: PermDock) => AgentKernel<TContext, V>;
};

/**
 * Whether `permdock` was built from `policy`, or from `policy` with hosted
 * grants merged in, which keeps the policy's own maps.
 */
function builtFrom(policy: Policy, permdock: PermDock): boolean {
  // A caller without types can pass anything.
  if (typeof permdock !== "object" || permdock === null) {
    return false;
  }
  const own = decideInternalsOf(permdock)?.policy;
  return (
    own !== undefined &&
    (own === policy ||
      (own.rolesByName === policy.rolesByName &&
        own.resources === policy.resources))
  );
}

export function createAgentKernel<
  TContext,
  TUser = unknown,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, Principal, V>,
  given: AgentKernelOptions<TContext, TUser>,
): AgentKernel<TContext, V> {
  const options = withApp(policy, given);
  const cache = new WeakMap<object, Promise<PermDock<V>>>();
  const reporters = new WeakMap<PermDock<V>, Report>();
  const agentRecords = new WeakMap<PermDock<V>, AgentRecord>();

  const report = (permdock: PermDock<V> | undefined, error: unknown): void => {
    if (permdock !== undefined) {
      reporters.get(permdock)?.(error);
    }
  };

  const fromContext = (context: TContext): Promise<PermDock<V>> => {
    if (typeof context === "object" && context !== null) {
      const hit = cache.get(context);
      if (hit !== undefined) {
        return hit;
      }
    }
    const built = (async (): Promise<PermDock<V>> => {
      const user = await resolveOrNull(() => options.subject(context));
      const actor = await actorFrom(options.actor, context);
      const delegate = options.delegation;
      const delegation =
        delegate === undefined
          ? undefined
          : ((await resolveOrNull(() => delegate(context))) ?? undefined);
      const { tenant } = await tenantScope(options.tenant, context);
      const errors: unknown[] = [];
      const requestValues = await requestContext(
        options.context,
        context,
        errors,
      );
      const wrap = options.wrap;
      const typedWrap = (created: PermDock<V>): PermDock<V> =>
        // SAFETY: wrap returns the instance it was given, decorated; the vocabulary is unchanged.
        wrap === undefined ? created : (wrap(created) as PermDock<V>);
      // A full Subject's own actor and delegation win over the options in core.
      const whole = isSubject(user) ? user : undefined;
      const acting = whole?.actor ?? actor;
      const agents = acting === undefined ? undefined : options.agents;
      const runOption = acting === undefined ? undefined : options.run;
      const build = (
        under: Delegation | undefined,
        forced: boolean,
        run?: AgentRun,
      ): ReturnType<typeof buildReportingInstance<TUser, Principal, V>> =>
        buildReportingInstance({
          policy,
          user:
            forced && whole !== undefined
              ? withRun(underDelegation(whole, under), run)
              : user,
          sources: options,
          scope: {
            tenant,
            actor:
              forced && whole?.actor === undefined
                ? actorWithRun(actor, run)
                : actor,
            delegation: under,
            context: requestValues,
          },
          errors,
          wrap: typedWrap,
        });
      if (
        acting === undefined ||
        (agents === undefined && runOption === undefined)
      ) {
        const { permdock, report: reportTo } = await build(delegation, false);
        reporters.set(permdock, reportTo);
        return permdock;
      }
      // `null`: the option is set and answered nothing usable, which denies.
      const run =
        runOption === undefined
          ? undefined
          : await runFrom(runOption, context, errors);
      const record =
        agents === undefined
          ? undefined
          : await loadAgent(agents, acting.id, tenant, errors);
      const own = whole?.delegation ?? delegation;
      const under = record === undefined ? own : agentDelegation(record, own);
      let made = await build(under, true, run ?? undefined);
      const principal = made.permdock.subject.principal?.id;
      const runAllowed =
        run === undefined ||
        (run !== null &&
          runPrincipal(run) === principal &&
          (record === undefined ||
            (mayRunAgent(record, run.requestedBy) &&
              (run.continuedBy === undefined ||
                mayRunAgent(record, run.continuedBy)))));
      const recordAllowed =
        record === undefined || mayRunAgent(record, principal);
      if (!(runAllowed && recordAllowed) && under !== NO_DELEGATION) {
        made = await build(NO_DELEGATION, true);
      }
      reporters.set(made.permdock, made.report);
      if (
        runAllowed &&
        recordAllowed &&
        record !== undefined &&
        record !== null
      ) {
        agentRecords.set(made.permdock, record);
      }
      return made.permdock;
    })();
    if (typeof context === "object" && context !== null) {
      cache.set(context, built);
      const release = (): void => {
        if (cache.get(context) === built) {
          cache.delete(context);
        }
      };
      built.then(release, release);
    }
    return built;
  };

  const boundary = options.boundary ?? "tool-args";
  const tools = options.tools ?? {};

  const over = (
    instance: (context: TContext) => Promise<PermDock<V>>,
  ): Omit<AgentKernel<TContext, V>, "forInstance"> => {
    const run = async (
      binding: ToolBinding,
      args: unknown,
      context: TContext,
      how: {
        readonly resume: boolean;
        readonly call: "adapter" | "simulate";
        readonly decideOptions: CheckOptions;
        readonly tool?: string;
      },
    ): Promise<CheckResult<V>> => {
      const onError = (error: unknown): void => {
        try {
          how.decideOptions.onError?.(error);
        } catch {
          // A failing sink must not turn a failure into a throw (invariant 1).
        }
      };
      let permdock: PermDock<V> | undefined;
      try {
        permdock = await instance(context);
        if (
          how.tool !== undefined &&
          !actorMayCallTool(permdock.subject.actor, how.tool)
        ) {
          const refused: Decision = {
            outcome: "denied",
            denials: [{ role: null, reason: "agent-tool-not-delegated" }],
            alternatives: [],
          };
          return {
            ok: true,
            permdock,
            data: undefined,
            raw: refused,
            decision: refused,
          };
        }
        let data: unknown;
        if (binding.data !== undefined) {
          try {
            data = await binding.data(args);
          } catch (error) {
            onError(error);
            return { ok: false, failure: "load-failed", permdock };
          }
          if (
            binding.permission.kind === "instance" &&
            (data === null || data === undefined)
          ) {
            return { ok: false, failure: "no-data", permdock };
          }
        }
        const untrusted = await untrustedFrom(options.untrusted, context);
        const name = how.tool ?? binding.name ?? "";
        const fingerprint = await fingerprintFrom(options.fingerprint, {
          operation: name,
          input: args,
          data,
          context,
        });
        const raw = runDecide(
          permdock,
          binding.permission,
          data,
          compact({
            adapter: options.adapter,
            boundary,
            call: how.call,
            args,
            untrusted: untrusted ? true : undefined,
            fingerprint,
            // The name is part of the approval token; an empty meta matches no
            // approval policy, the same as none.
            operation: { name, meta: binding.meta ?? {} },
            toolCall: compact({
              ...how.decideOptions.toolCall,
              operation: how.tool,
              tool: how.decideOptions.toolCall?.tool ?? how.tool,
            }),
          }),
        );
        const decision = how.resume
          ? await resumeDecision({
              decision: raw,
              permission: binding.permission,
              subject: permdock.subject,
              store: options.store,
              resource: resourceRef(binding.permission, data),
              adapter: options.adapter,
              token:
                how.decideOptions.resumeToken ??
                (await storedApprovalToken(options.store, raw, {
                  denyPending: how.decideOptions.denyPending === true,
                })),
              ...(how.decideOptions.step === undefined
                ? {}
                : { step: how.decideOptions.step }),
            })
          : raw;
        return { ok: true, permdock, data, raw, decision };
      } catch (error) {
        onError(error);
        return compact<CheckResult<V>>({
          ok: false,
          failure: "failed",
          permdock,
        });
      }
    };

    const check = (
      binding: ToolBinding,
      args: unknown,
      context: TContext,
      checkOptions: CheckOptions = {},
    ): Promise<CheckResult<V>> =>
      run(
        binding,
        args,
        context,
        compact({
          resume: checkOptions.simulate !== true,
          call: checkOptions.simulate === true ? "simulate" : "adapter",
          decideOptions: checkOptions,
          tool: checkOptions.tool,
        }),
      );

    const verdictOf = (
      checked: CheckResult<V>,
      binding: ToolBinding,
      toolName: string,
    ): ToolVerdict => {
      if (!checked.ok) {
        if (checked.failure !== "no-data" || checked.permdock === undefined) {
          return {
            outcome: "denied",
            decision: null,
            permission: binding.permission,
            reason: thrownReason(toolName),
          };
        }
        const decision = {
          outcome: "denied" as const,
          denials: [{ role: null, reason: "validation" as const }],
          alternatives: [],
        };
        return {
          outcome: "denied",
          decision,
          permission: binding.permission,
          reason: modelReason(
            decision,
            binding.permission,
            checked.permdock.subject.principal?.id,
          ),
        };
      }
      const { permdock, decision, data } = checked;
      if (decision.outcome === "granted") {
        return {
          outcome: "granted",
          decision,
          permission: binding.permission,
          data,
        };
      }
      if (decision.outcome === "approval-required") {
        return {
          outcome: "approval-required",
          decision,
          permission: binding.permission,
          data,
          token: decision.token,
          summary: modelReason(
            decision,
            binding.permission,
            permdock.subject.principal?.id,
          ),
        };
      }
      return compact<ToolVerdict>({
        outcome: "denied",
        decision,
        permission: binding.permission,
        reason: modelReason(
          decision,
          binding.permission,
          permdock.subject.principal?.id,
        ),
        stepUp:
          options.stepUp === true
            ? stepUpFor(permdock, binding.permission, data, decision)
            : undefined,
      });
    };

    const evaluate = async (
      binding: ToolBinding,
      toolName: string,
      args: unknown,
      context: TContext,
      decideOptions: DecideToolOptions = {},
    ): Promise<ToolVerdict> => {
      const checked = await check(binding, args, context, {
        ...decideOptions,
        tool: toolName,
      });
      return relabel(verdictOf(checked, binding, toolName), checked.permdock);
    };

    const relabel = (
      verdict: ToolVerdict,
      permdock: PermDock<V> | undefined,
    ): ToolVerdict => {
      const hook = options.deniedText;
      if (hook === undefined || verdict.outcome === "granted") {
        return verdict;
      }
      const onError = (error: unknown): void => {
        report(permdock, error);
      };
      if (verdict.outcome === "denied") {
        return {
          ...verdict,
          reason: refusalText(
            hook,
            {
              decision: verdict.decision,
              permission: verdict.permission,
              text: verdict.reason,
            },
            onError,
          ),
        };
      }
      return {
        ...verdict,
        summary: refusalText(
          hook,
          {
            decision: verdict.decision,
            permission: verdict.permission,
            text: verdict.summary,
          },
          onError,
        ),
      };
    };

    const tokenFor = async (
      binding: ToolBinding,
      toolName: string,
      args: unknown,
      context: TContext,
    ): Promise<string | undefined> => {
      const checked = await run(binding, args, context, {
        resume: false,
        call: "adapter",
        decideOptions: {},
        tool: toolName,
      });
      return checked.ok && checked.raw.outcome === "approval-required"
        ? checked.raw.token
        : undefined;
    };

    const decideTool = (
      toolName: string,
      args: unknown,
      context: TContext,
      decideOptions: DecideToolOptions = {},
    ): Promise<ToolVerdict> => {
      const binding = Object.hasOwn(tools, toolName)
        ? tools[toolName]
        : undefined;
      if (binding === undefined) {
        return Promise.resolve(
          relabel(
            {
              outcome: "denied",
              decision: null,
              permission: undefined,
              reason: unmappedReason(toolName),
            },
            undefined,
          ),
        );
      }
      return evaluate(binding, toolName, args, context, decideOptions);
    };

    const allowedToolNames = async (
      context: TContext,
      listOptions: { readonly eligible?: boolean } = {},
    ): Promise<ReadonlySet<string>> => {
      const permdock = await instance(context);
      const preview =
        listOptions.eligible === true ? eligiblePreview(permdock) : undefined;
      const allowed = new Set<string>();
      for (const [name, binding] of Object.entries(tools)) {
        if (
          actorMayCallTool(permdock.subject.actor, name) &&
          (permdock.mayUse(binding.permission) ||
            preview?.mayUse(binding.permission) === true)
        ) {
          allowed.add(name);
        }
      }
      return allowed;
    };

    const operationCatalog = async (
      context: TContext,
    ): Promise<OperationCatalog> => {
      const bindings = Object.entries(tools);
      let subject: Subject | undefined;
      let verdicts: readonly Omit<
        OperationCatalogEntry,
        "name" | "permission"
      >[];
      try {
        const permdock = await instance(context);
        const untrusted = await untrustedFrom(options.untrusted, context);
        const listed = listingVerdictsOf(permdock);
        const { actor } = permdock.subject;
        subject = permdock.subject;
        verdicts = bindings.map(([name, binding]) =>
          actorMayCallTool(actor, name)
            ? listed(binding.permission, {
                operation: binding.meta ?? {},
                untrusted,
              })
            : { outcome: "denied", reason: "agent-tool-not-delegated" },
        );
      } catch {
        subject = undefined;
        verdicts = bindings.map(() => ({
          outcome: "denied",
          reason: "closure-error",
        }));
      }
      const operations = bindings.map(([name, binding], index) =>
        compact<OperationCatalogEntry>({
          name,
          permission: binding.permission,
          outcome: verdicts[index]?.outcome ?? "denied",
          reason: verdicts[index]?.reason,
        }),
      );
      const actor = subject?.actor;
      return freezeDeep({
        operations,
        fingerprint: sha256Digest(
          canonicalJson({
            policy: policy.fingerprint,
            principal: subject?.principal?.id ?? null,
            tenant: subject?.principal?.tenant ?? null,
            actor:
              actor === undefined ? null : { id: actor.id, kind: actor.kind },
            delegation: toWireDelegation(subject?.delegation) ?? null,
            operations: operations.map((entry) => [
              entry.name,
              entry.permission.key,
              entry.outcome,
              entry.reason ?? null,
            ]),
          }),
        ),
      });
    };

    return {
      instance,
      decideTool,
      evaluate,
      check,
      tokenFor,
      operationCatalog,
      allowedToolNames,
      report,
      agentOf: (permdock) => agentRecords.get(permdock),
    };
  };

  // The parameter takes any vocabulary so the type stays covariant in `V`;
  // `builtFrom` is the check that the instance belongs to this policy.
  const forInstance = (permdock: PermDock): AgentKernel<TContext, V> => {
    // SAFETY: both branches are instances of this kernel's policy, which carries V.
    const bound = Promise.resolve(
      (builtFrom(policy, permdock)
        ? permdock
        : getPermDockSync(policy, anonymousSubject())) as PermDock<V>,
    );
    return { ...over(() => bound), forInstance };
  };

  return { ...over(fromContext), forInstance };
}
