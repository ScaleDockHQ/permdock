import type { StepStore } from "../approvals/step-store.ts";
import type { ApprovalStore } from "../approvals/types.ts";
import type { Automation, AutomationSource } from "../core/automation.ts";
import type { Decision, Denial, DenialReason } from "../core/decision.ts";
import type { AuthEvent, SinkEvent } from "../core/event-types.ts";
import type {
  DecisionSink,
  TokenSigner,
  TokenVerifier,
} from "../core/interfaces.ts";
import type { Operation } from "../core/operations.ts";
import type {
  DecideOptions,
  PermDock,
  PermDockOptions,
} from "../core/permdock.ts";
import type { Permission } from "../core/permission-types.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { PrincipalSource } from "../core/principal-source.ts";
import type {
  Actor,
  AgentRun,
  AuthorizationDetail,
  Delegation,
  Principal,
  Subject,
} from "../core/subject.ts";
import type { Instant } from "../core/time.ts";
import type { PermDockWrap } from "../core/wrap.ts";
import type { OtelWrap } from "../otel/types.ts";
import type {
  RunAutomation,
  RunBinding,
  RunPrincipal,
  RunResource,
} from "../server/run-ticket.ts";
import type { ApprovalWaiter } from "./waiter.ts";

import { createAgentKernel } from "../agent/kernel.ts";
import { requestApproval, resumeDecision } from "../approvals/helpers.ts";
import { memoryStepStore } from "../approvals/step-store.ts";
import { agentRunOf, runPrincipal } from "../core/agent-run.ts";
import { withApp } from "../core/app.ts";
import { parseAutomation } from "../core/automation.ts";
import { compact } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { isId } from "../core/ids.ts";
import { ownRecord } from "../core/paths.ts";
import { getPermDock as getCorePermDock } from "../core/permdock.ts";
import { findPermission } from "../core/permission-registry.ts";
import { automationEvent } from "../core/sink.ts";
import { anonymousSubject } from "../core/subject.ts";
import { isThenable } from "../core/thenable.ts";
import { composeWraps } from "../core/wrap.ts";
import { signRunTicket, subjectFromRunTicket } from "../server/run-ticket.ts";

function writeQuietly(sink: DecisionSink, event: SinkEvent): void {
  try {
    const written = sink.write([event]);
    if (isThenable(written)) {
      void Promise.resolve(written).catch(() => undefined);
    }
  } catch {
    // a sink never influences a run
  }
}

/**
 * Whether a run is still live, read on every `getPermDock`: `false` for a run
 * that ended, was cancelled or is unknown. Keeps a run ticket from outliving
 * its run in the app's own run ledger.
 */
export type RunSource = {
  /** Names the implementation in errors and events. */
  readonly name?: string;
  /**
   * Whether the run `id` (the ticket's `jti`) in `tenant` may still act. A
   * throw is `false`.
   */
  live: (
    id: string,
    options?: { readonly tenant?: string },
  ) => boolean | Promise<boolean>;
};

export type WorkflowPermDockOptions = PermDockOptions & {
  /** Signs the run tickets `start` mints. */
  readonly signer: TokenSigner;
  /** Verifies run tickets in `getPermDock`. */
  readonly verifier: TokenVerifier;
  /** Loads the principal a run acts as, live, on every `getPermDock`. */
  readonly principals: PrincipalSource;
  /**
   * The live automation records, read by `start` and on every `getPermDock`.
   * Absent, `start` denies and a ticket of an automation is refused; `startRun`
   * does not read it.
   */
  readonly automations?: AutomationSource;
  /**
   * Where `awaitApproval` and `decideStep` open and resume requests; the same
   * option name as every other adapter.
   */
  readonly store?: ApprovalStore;
  /**
   * Where `decideStep` records which step spent an approval, so a replay of
   * that step resumes again. Defaults to a `memoryStepStore()` of this adapter;
   * a run whose steps replay in another process needs a shared store, and
   * without one such a replay denies.
   */
  readonly steps?: StepStore;
  /** Suspends `awaitApproval` until a request is decided. */
  readonly waiter?: ApprovalWaiter;
  /**
   * The run ledger: a run it does not report live gives an anonymous instance
   * that denies everything. Absent, the ticket alone decides.
   */
  readonly runs?: RunSource;
  readonly audience?: string | readonly string[];
  readonly issuer?: string;
  /** Run ticket lifetime in seconds. Defaults to 86400; a run past it denies. */
  readonly expiresIn?: number;
  readonly onAuth?: (event: AuthEvent) => void;
  /** `(permdock) => withOtel(permdock, options)` from `permdock/otel`. */
  readonly otel?: OtelWrap;
  /**
   * Wraps each instance after `otel`; build it with `wrapPermDock` to cover
   * derived instances.
   */
  readonly wrap?: PermDockWrap;
  /**
   * Accept `mode: 'system'` automation records, which run as a `kind:
   * 'service'` principal holding the record's `roles` with no live publisher
   * check. Off by default so a `system` record denies unless opted in.
   */
  readonly systemAutomations?: boolean;
};

export type AutomationOptions = {
  /** The tenant the automation is read for. */
  readonly tenant?: string;
  /**
   * The caller starting the run. It needs only the automation's `run`
   * permission and lends the run nothing. Absent: server code starts the run,
   * which an automation without `run` requires.
   */
  readonly caller?: PermDock;
  /** The row `run` is decided on, when it is an instance permission. */
  readonly row?: unknown;
  /**
   * The event that started the run, as JSON. Kept in `subject.context.trigger`;
   * never a grant.
   */
  readonly trigger?: Readonly<Record<string, unknown>>;
  /** The run id (`jti`); a fresh UUID when absent. */
  readonly id?: string;
  readonly binding?: RunBinding;
  /**
   * The record the run is bound to. The automation's permissions on
   * `resource.type` then hold on that id only, through an
   * `authorization_details` `identifier`; a check on another id, or with no
   * row, denies. Its other permissions are unchanged. A type none of its
   * permissions is on denies the start.
   */
  readonly resource?: RunResource;
  readonly now?: Instant;
};

export type StartAutomationResult =
  | {
      readonly outcome: "started";
      readonly ticket: string;
      readonly run: {
        readonly id: string;
        readonly automation: RunAutomation;
        readonly resource?: RunResource;
      };
    }
  | { readonly outcome: "denied"; readonly denials: readonly Denial[] };

export type StartRunOptions = {
  /**
   * The person the run acts for: a subject with a principal of kind `user` (or
   * no kind) and no actor or delegation of its own. Only the principal's `id`
   * and `tenant` reach the ticket; its roles are loaded again on every step.
   */
  readonly subject: Subject;
  /**
   * The agent that runs the work. An actor of kind `agent` calls only the
   * operations its `tools` list names, at most 256.
   */
  readonly actor: Actor;
  /**
   * The run's ceiling. Required: the ticket never carries the person's full
   * authority.
   */
  readonly delegation: Delegation;
  /**
   * Who requested the run and who continued it after an intervention. The one
   * it is decided for must be the subject's principal.
   */
  readonly run?: AgentRun;
  /** Ticket lifetime in whole seconds; the adapter's `expiresIn` when absent. */
  readonly ttl?: number;
  /** The run id (`jti`); a fresh UUID when absent. */
  readonly id?: string;
  readonly now?: Instant;
};

export type StartRunResult =
  | {
      readonly outcome: "started";
      readonly ticket: string;
      readonly run: {
        readonly id: string;
        readonly principal: string;
        readonly actor: { readonly id: string; readonly kind: string };
        readonly tenant?: string;
      };
    }
  | { readonly outcome: "denied"; readonly denials: readonly Denial[] };

export type DecideStepOptions = {
  /**
   * Names one execution of the step: unique to it within the run and the same
   * on its retries and replays, such as the `stepId` a durable runner gives the
   * step. It comes from the runner, never from model output.
   */
  readonly stepId: string;
};

/**
 * What `decideStep` answers, as plain JSON a durable runner can store. `token`
 * names the approval request to wait for; `detail` is the approval cause of a
 * denial with reason `approval`.
 */
export type StepVerdict =
  | { readonly outcome: "granted" }
  | {
      readonly outcome: "approval-required";
      readonly token: string;
      /** When the request expires; absent without a `store`. */
      readonly expiresAt?: string;
    }
  | {
      readonly outcome: "denied";
      readonly reason: DenialReason;
      readonly detail?: string;
    };

export type AwaitApprovalOptions = DecideOptions & {
  /**
   * The resource the approval request names; defaults to the permission's
   * resource and the row's `id`.
   */
  readonly resource?: { readonly type: string; readonly id?: string };
  /** Seconds the request stays open; the store's `ttl` when absent. */
  readonly ttl?: number;
  readonly signal?: AbortSignal;
};

export type WorkflowPermDock<V extends PolicyVocabulary = PolicyVocabulary> = {
  /**
   * Starts a run of the automation `id` and returns its run ticket. Denied when
   * the automation is unknown or revoked (`validation`) or when the caller is
   * not granted its `run` permission.
   */
  readonly start: (
    id: string,
    options?: AutomationOptions,
  ) => Promise<StartAutomationResult>;
  /**
   * The PermDock of a run, rebuilt from its ticket: the principal loaded live,
   * narrowed to the automation's permissions and to any policy delegation to
   * `actor('automation')`. A changed, revoked or unknown automation, or a
   * publisher who is gone, gives an anonymous instance that denies everything.
   */
  readonly getPermDock: (ticket: string) => Promise<PermDock<V>>;
  /**
   * Decides `permission`; on `approval-required` opens a request, waits on the
   * `waiter`, then rebuilds the run from its ticket and decides again with the
   * token. The second decision reads the publisher's rights as of then, so a
   * demotion while waiting denies.
   */
  readonly awaitApproval: (
    ticket: string,
    permission: Permission,
    data?: unknown,
    options?: AwaitApprovalOptions,
  ) => Promise<Decision>;
  /**
   * The first half of `awaitApproval`, for runners that wait outside the call:
   * decides, and on `approval-required` opens the request and returns the
   * decision with its token.
   */
  readonly openApproval: (
    ticket: string,
    permission: Permission,
    data?: unknown,
    options?: AwaitApprovalOptions,
  ) => Promise<Decision>;
  /**
   * The second half: rebuilds the run from its ticket and decides again with
   * the approval `token`. A request still pending denies with reason
   * `approval`.
   */
  readonly resumeApproval: (
    ticket: string,
    permission: Permission,
    token: string,
    data?: unknown,
    options?: AwaitApprovalOptions,
  ) => Promise<Decision>;
  /**
   * Starts a run of an agent on behalf of a person and returns its run ticket.
   * The ticket names the person, the agent, the delegation, the tenant and an
   * expiry under the signature; it carries no role and no grant. Denied with
   * reason `validation` for input a ticket cannot carry; never throws.
   */
  readonly startRun: (options: StartRunOptions) => Promise<StartRunResult>;
  /**
   * Decides one operation call of a run inside a step: rebuilds the run from
   * its ticket with the person's rights as of now, loads the row, decides and,
   * with a `store`, opens or resumes the approval request. An approval is spent
   * once per `stepId`: a retry or replay of the same step is granted again, and
   * any other step or run on that approval is denied. Limits count every call.
   * Never throws.
   */
  readonly decideStep: <TInput>(
    ticket: string,
    operation: Operation<TInput>,
    input: NoInfer<TInput>,
    options: DecideStepOptions,
  ) => Promise<StepVerdict>;
};

const DEFAULT_TTL = 86_400;

function deniedStep(reason: DenialReason, detail?: unknown): StepVerdict {
  return Object.freeze(
    compact<StepVerdict>({
      outcome: "denied",
      reason,
      detail: typeof detail === "string" ? detail : undefined,
    }),
  );
}

function deniedRun(cause: string): StartRunResult {
  return freezeDeep({
    outcome: "denied" as const,
    denials: [{ role: null, reason: "validation" as const, detail: { cause } }],
  });
}

/**
 * The `tools` list of an actor as a ticket carries it; `null` when it is no
 * list.
 */
function toolsOf(actor: Actor): readonly string[] | null | undefined {
  const tools = Object.hasOwn(actor, "tools") ? actor["tools"] : undefined;
  if (tools === undefined) {
    return undefined;
  }
  return Array.isArray(tools) && tools.every(isId) ? [...tools] : null;
}

function deniedStart(
  reason: Denial["reason"],
  detail?: unknown,
): StartAutomationResult {
  return freezeDeep({
    outcome: "denied" as const,
    denials: [compact<Denial>({ role: null, reason, detail })],
  });
}

async function readAutomation(
  source: AutomationSource,
  id: string,
  tenant: string | undefined,
): Promise<Automation | undefined> {
  try {
    const found = await source.automation(id, compact({ tenant }));
    const parsed = found === null ? undefined : parseAutomation(found);
    return parsed === undefined || parsed.revoked === true ? undefined : parsed;
  } catch {
    return undefined;
  }
}

async function runIsLive(
  runs: RunSource,
  ticket: RunPrincipal["runTicket"],
): Promise<boolean> {
  try {
    return (
      (await runs.live(ticket.jti, compact({ tenant: ticket.tenant }))) === true
    );
  } catch {
    return false;
  }
}

function idOf(row: unknown): string | undefined {
  if (row === null || typeof row !== "object") {
    return undefined;
  }
  const id: unknown = Reflect.get(row, "id");
  return typeof id === "string" ? id : undefined;
}

function targetOf(
  permission: Permission,
  data: unknown,
  resource: AwaitApprovalOptions["resource"],
): { readonly type: string; readonly id?: string } {
  return resource ?? compact({ type: permission.resource, id: idOf(data) });
}

/**
 * Creates the PermDock for durable runs of published automations. A run acts as
 * the automation's principal with that principal's rights at each step,
 * narrowed to the automation's operations; the trigger is recorded and never
 * grants.
 */
export function createPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
>(
  policy: Policy<TUser, TPrincipal, V>,
  given: WorkflowPermDockOptions,
): WorkflowPermDock<V> {
  const options = withApp(policy, given);
  const {
    signer,
    verifier,
    principals,
    automations,
    store: approvals,
    steps = memoryStepStore(),
    waiter,
    runs,
    audience,
    issuer,
    expiresIn = DEFAULT_TTL,
    onAuth,
    otel,
    wrap,
    systemAutomations = false,
    ...permdockOptions
  } = options;
  const instanceWrap = composeWraps(otel, wrap);
  // `decideStep` decides on the run's instance, so no subject option runs.
  const kernel = createAgentKernel<object, TUser, V>(
    policy,
    compact({
      adapter: "workflow",
      subject: () => anonymousSubject(),
      store: approvals,
    }),
  );

  const instanceFor = async (subject: Subject): Promise<PermDock<V>> => {
    const instance = await getCorePermDock(policy, subject, permdockOptions);
    return instanceWrap === undefined ? instance : instanceWrap(instance);
  };

  const publisherCanAssign = async (
    automation: Automation,
  ): Promise<boolean> => {
    const publisher = await principals.principal(
      automation.publishedBy,
      compact({ tenant: automation.tenant }),
    );
    if (publisher === null) {
      return false;
    }
    const instance = await instanceFor({ principal: publisher, context: {} });
    const roles = new Set(
      instance
        .assignableRoles(compact({ tenant: automation.tenant }))
        .map((role) => role.key),
    );
    const ceiling = new Set(
      instance
        .assignablePermissions(compact({ tenant: automation.tenant }))
        .map((leaf) => leaf.key),
    );
    return (
      (automation.roles ?? []).every((role) => roles.has(role)) &&
      automation.permissions.every((key) => ceiling.has(key))
    );
  };

  const getPermDock = async (ticket: string): Promise<PermDock<V>> => {
    let current: Automation | undefined;
    const tracked: AutomationSource = {
      async automation(id, readOptions) {
        current =
          automations === undefined
            ? undefined
            : await readAutomation(automations, id, readOptions?.tenant);
        return current ?? null;
      },
    };
    const live: PrincipalSource = {
      async principal(id, readOptions) {
        if (current === undefined) {
          return principals.principal(id, readOptions);
        }
        if (id !== current.principal) {
          return null;
        }
        if (current.mode === "publisher") {
          return principals.principal(id, readOptions);
        }
        if (current.mode === "system") {
          if (!systemAutomations || current.tenant === undefined) {
            return null;
          }
          return freezeDeep({
            id: current.principal,
            kind: "service" as const,
            tenant: current.tenant,
            memberships: [
              {
                scope: "tenant",
                id: current.tenant,
                roles: current.roles ?? [],
              },
            ],
          });
        }
        if (
          current.tenant === undefined ||
          !(await publisherCanAssign(current))
        ) {
          return null;
        }
        return freezeDeep({
          id: current.principal,
          kind: "service" as const,
          tenant: current.tenant,
          memberships: [
            { scope: "tenant", id: current.tenant, roles: current.roles ?? [] },
          ],
        });
      },
    };
    let subject: Subject<RunPrincipal>;
    try {
      subject = await subjectFromRunTicket(
        ticket,
        compact({
          verifier,
          principals: live,
          automations: tracked,
          audience,
          issuer,
          onAuth,
        }),
      );
    } catch {
      subject = { principal: null, context: {} };
    }
    if (
      runs !== undefined &&
      subject.principal !== null &&
      !(await runIsLive(runs, subject.principal.runTicket))
    ) {
      subject = { principal: null, context: {} };
    }
    return instanceFor(subject);
  };

  const start = async (
    id: string,
    startOptions: AutomationOptions = {},
  ): Promise<StartAutomationResult> => {
    const automation =
      automations === undefined
        ? undefined
        : await readAutomation(automations, id, startOptions.tenant);
    if (automation === undefined) {
      return deniedStart("validation", { cause: "automation-unavailable" });
    }
    if (automation.mode === "system" && !systemAutomations) {
      return deniedStart("validation", {
        cause: "system-automations-disabled",
      });
    }
    const { caller } = startOptions;
    if (caller !== undefined) {
      const run =
        automation.run === undefined
          ? undefined
          : findPermission(policy.permissions, automation.run);
      if (run === undefined) {
        return deniedStart("no-grant", { permission: automation.run ?? null });
      }
      const decision = caller.decide(run, startOptions.row);
      if (decision.outcome !== "granted") {
        return freezeDeep({
          outcome: "denied" as const,
          denials:
            decision.outcome === "denied"
              ? decision.denials
              : [{ role: null, reason: "approval" as const }],
        });
      }
    }
    const { resource } = startOptions;
    if (resource !== undefined && !(isId(resource.type) && isId(resource.id))) {
      return deniedStart("validation", { cause: "resource-invalid" });
    }
    const scopes: string[] = [];
    const bound: string[] = [];
    for (const key of automation.permissions) {
      const leaf = findPermission(policy.permissions, key);
      if (leaf === undefined) {
        return deniedStart("validation", { permission: key });
      }
      if (resource !== undefined && leaf.resource === resource.type) {
        bound.push(leaf.action);
      } else {
        scopes.push(leaf.scope);
      }
    }
    if (resource !== undefined && bound.length === 0) {
      return deniedStart("validation", { resource: resource.type });
    }
    const authorizationDetails: readonly AuthorizationDetail[] | undefined =
      resource === undefined
        ? undefined
        : [{ type: resource.type, identifier: resource.id, actions: bound }];
    const runId = startOptions.id ?? globalThis.crypto.randomUUID();
    const runAutomation = { id: automation.id, version: automation.version };
    const signed = await signRunTicket(
      compact({
        principal: automation.principal,
        kind: "automation" as const,
        actor: { id: automation.id, kind: "automation" },
        delegation: compact({ scopes, authorizationDetails }),
        automation: runAutomation,
        tenant: automation.tenant,
        trigger: startOptions.trigger,
        binding: startOptions.binding,
        resource,
        id: runId,
        expiresIn,
      }),
      signer,
      compact({ audience, now: startOptions.now }),
    );
    if (permdockOptions.sink !== undefined) {
      writeQuietly(
        permdockOptions.sink,
        automationEvent({ operation: "run", automation, run: runId }),
      );
    }
    return freezeDeep({
      outcome: "started" as const,
      ticket: signed,
      run: compact({ id: runId, automation: runAutomation, resource }),
    });
  };

  const opened = async (
    ticket: string,
    permission: Permission,
    data: unknown,
    decideOptions: AwaitApprovalOptions,
  ): Promise<{ readonly decision: Decision; readonly expiresAt?: string }> => {
    const { resource, ttl, signal: _signal, ...rest } = decideOptions;
    const first = await getPermDock(ticket);
    const decision = first.decide(permission, data, rest);
    if (decision.outcome !== "approval-required" || approvals === undefined) {
      return { decision };
    }
    const request = await requestApproval(
      approvals,
      decision,
      compact({
        permission,
        resource: targetOf(permission, data, resource),
        subject: first.subject,
        adapter: "workflow",
        ttl,
      }),
    );
    return { decision, expiresAt: request.expiresAt };
  };

  const openApproval = async (
    ticket: string,
    permission: Permission,
    data?: unknown,
    decideOptions: AwaitApprovalOptions = {},
  ): Promise<Decision> =>
    (await opened(ticket, permission, data, decideOptions)).decision;

  const resumeApproval = async (
    ticket: string,
    permission: Permission,
    token: string,
    data?: unknown,
    decideOptions: AwaitApprovalOptions = {},
  ): Promise<Decision> => {
    const { resource, ttl: _ttl, signal: _signal, ...rest } = decideOptions;
    const run = await getPermDock(ticket);
    const decision = run.decide(permission, data, rest);
    if (approvals === undefined) {
      return decision;
    }
    return resumeDecision({
      decision,
      permission,
      subject: run.subject,
      store: approvals,
      resource: targetOf(permission, data, resource),
      adapter: "workflow",
      token,
    });
  };

  const awaitApproval = async (
    ticket: string,
    permission: Permission,
    data?: unknown,
    decideOptions: AwaitApprovalOptions = {},
  ): Promise<Decision> => {
    if (waiter === undefined) {
      const {
        resource: _resource,
        ttl: _ttl,
        signal: _signal,
        ...rest
      } = decideOptions;
      return (await getPermDock(ticket)).decide(permission, data, rest);
    }
    const { decision, expiresAt } = await opened(
      ticket,
      permission,
      data,
      decideOptions,
    );
    if (decision.outcome !== "approval-required" || expiresAt === undefined) {
      return decision;
    }
    try {
      await waiter.wait(
        decision.token,
        compact({
          expiresAt: { epochMilliseconds: Date.parse(expiresAt) },
          signal: decideOptions.signal,
        }),
      );
    } catch {
      // The store decides below: a request still pending denies with reason approval.
    }
    return resumeApproval(
      ticket,
      permission,
      decision.token,
      data,
      decideOptions,
    );
  };

  const startRun = async (input: StartRunOptions): Promise<StartRunResult> => {
    try {
      const fields = ownRecord(input) ?? {};
      const subject = ownRecord(fields["subject"]);
      const principal = ownRecord(subject?.["principal"]);
      const principalId = principal?.["id"];
      if (!isId(principalId)) {
        return deniedRun("principal-missing");
      }
      const kind = principal?.["kind"];
      if (kind !== undefined && kind !== "user") {
        return deniedRun("principal-not-user");
      }
      if (
        subject?.["actor"] !== undefined ||
        subject?.["delegation"] !== undefined
      ) {
        return deniedRun("subject-already-delegated");
      }
      const actor = ownRecord(fields["actor"]);
      const actorId = actor?.["id"];
      const actorKind = actor?.["kind"];
      if (
        actor === undefined ||
        !isId(actorId) ||
        !isId(actorKind) ||
        actorKind === "automation"
      ) {
        return deniedRun("actor-invalid");
      }
      const tools = toolsOf({ ...actor, id: actorId, kind: actorKind });
      if (tools === null) {
        return deniedRun("actor-invalid");
      }
      const run =
        fields["run"] === undefined ? undefined : agentRunOf(fields["run"]);
      if (
        fields["run"] !== undefined &&
        (run === undefined || runPrincipal(run) !== principalId)
      ) {
        return deniedRun("run-invalid");
      }
      const tenant = principal?.["tenant"];
      const runId = input.id ?? globalThis.crypto.randomUUID();
      const signed = await signRunTicket(
        compact({
          principal: principalId,
          kind: "caller" as const,
          actor: compact({ id: actorId, kind: actorKind, act: actor["act"] }),
          delegation: input.delegation,
          tenant: isId(tenant) ? tenant : undefined,
          binding: tools === undefined ? undefined : { tools },
          run,
          id: runId,
          expiresIn: input.ttl ?? expiresIn,
        }),
        signer,
        compact({ audience, now: input.now }),
      );
      return freezeDeep({
        outcome: "started" as const,
        ticket: signed,
        run: compact({
          id: runId,
          principal: principalId,
          actor: { id: actorId, kind: actorKind },
          tenant: isId(tenant) ? tenant : undefined,
        }),
      });
    } catch {
      return deniedRun("ticket-invalid");
    }
  };

  const decideStep = async <TInput>(
    ticket: string,
    operation: Operation<TInput>,
    input: NoInfer<TInput>,
    stepOptions: DecideStepOptions,
  ): Promise<StepVerdict> => {
    try {
      const stepId = ownRecord(stepOptions)?.["stepId"];
      const named = ownRecord(operation);
      const key = ownRecord(named?.["permission"])?.["key"];
      const permission =
        typeof key === "string"
          ? findPermission(policy.permissions, key)
          : undefined;
      if (
        !isId(stepId) ||
        named === undefined ||
        !isId(named["name"]) ||
        permission === undefined ||
        permission.key !== key
      ) {
        return deniedStep("validation");
      }
      const run = await getPermDock(ticket);
      const { principal } = run.subject;
      if (principal === null) {
        return deniedStep("anonymous");
      }
      // SAFETY: getPermDock builds the subject of a verified ticket with `runTicket` on its principal.
      const runId = (principal as RunPrincipal).runTicket.jti;
      const verdict = await kernel.forInstance(run).evaluate(
        // The policy's own leaf decides, whatever object the operation carries.
        { ...operation, permission },
        named["name"],
        input,
        {},
        {
          toolCall: { toolCallId: stepId, runId },
          step: { store: steps, id: JSON.stringify([runId, stepId]) },
        },
      );
      if (verdict.outcome === "granted") {
        return Object.freeze({ outcome: "granted" });
      }
      if (verdict.outcome === "denied") {
        const denial = verdict.decision?.denials[0];
        return deniedStep(denial?.reason ?? "closure-error", denial?.detail);
      }
      let expiresAt: string | undefined;
      try {
        expiresAt = (await approvals?.get(verdict.token))?.expiresAt;
      } catch {
        expiresAt = undefined;
      }
      return Object.freeze(
        compact<StepVerdict>({
          outcome: "approval-required",
          token: verdict.token,
          expiresAt,
        }),
      );
    } catch {
      return deniedStep("closure-error");
    }
  };

  return Object.freeze({
    start,
    getPermDock,
    awaitApproval,
    openApproval,
    resumeApproval,
    startRun,
    decideStep,
  });
}
