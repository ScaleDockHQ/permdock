import type { DecisionEvent } from "../core/event-types.ts";
import type { PermDock } from "../core/permdock.ts";
import type { PolicyVocabulary } from "../core/policy-types.ts";
import type {
  OtelApi,
  OtelOptions,
  OtelSpan,
  OtelTracer,
  StructuralLogger,
} from "./types.ts";

import { compact } from "../core/compact.ts";
import { appObligationNames } from "../core/ocsf.ts";
import { wrapPermDock } from "../core/wrap.ts";
import {
  ERROR_TYPE,
  GENAI_SEMCONV_PIN,
  GEN_AI_AGENT_ID,
  GEN_AI_REQUEST_MODEL,
  GEN_AI_TOOL_CALL_ID,
  GEN_AI_TOOL_NAME,
  USER_ID,
  USER_ROLES,
} from "./types.ts";

export { GENAI_SEMCONV_PIN };

const FORBIDDEN: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const SPAN_STATUS_ERROR = 2;

// `@opentelemetry/api` 1.x keeps registered providers on this global, so
// reading it needs neither the package nor a Node module loader.
const OTEL_REGISTRY = Symbol.for("opentelemetry.js.api.1");
const OTEL_SPAN_KEY = Symbol.for("OpenTelemetry Context Key SPAN");

type OtelRegistry = {
  readonly trace?: { readonly getTracer?: OtelApi["trace"]["getTracer"] };
  readonly metrics?: {
    readonly getMeter?: NonNullable<OtelApi["metrics"]>["getMeter"];
  };
  readonly context?: {
    readonly active?: () =>
      | { readonly getValue?: (key: symbol) => unknown }
      | undefined;
  };
};

function registry(): OtelRegistry | undefined {
  // SAFETY: reading one symbol key of globalThis; the value stays unknown until checked.
  const value = (globalThis as Record<symbol, unknown>)[OTEL_REGISTRY];
  // SAFETY: the object @opentelemetry/api registers there; every member is optional and read with ?.
  return typeof value === "object" && value !== null
    ? (value as OtelRegistry)
    : undefined;
}

const NOOP_TRACER: OtelTracer = { startSpan: () => ({}) };

// Looked up per call, so a provider registered after `instrument()` is used.
const registryApi: OtelApi = {
  trace: {
    getTracer: (name) => registry()?.trace?.getTracer?.(name) ?? NOOP_TRACER,
    getActiveSpan: () =>
      // SAFETY: the OpenTelemetry context stores the active Span under OTEL_SPAN_KEY.
      registry()?.context?.active?.()?.getValue?.(OTEL_SPAN_KEY) as
        | OtelSpan
        | undefined,
  },
  metrics: {
    getMeter: (name) =>
      registry()?.metrics?.getMeter?.(name) ?? {
        createCounter: () => ({ add: () => undefined }),
        createHistogram: () => ({ record: () => undefined }),
      },
  },
};

function resolveApi(injected: OtelApi | undefined): OtelApi | undefined {
  if (injected !== undefined) {
    return injected;
  }
  return registry() === undefined ? undefined : registryApi;
}

function safeCall(fn: () => void, logger: StructuralLogger | undefined): void {
  try {
    fn();
  } catch (error) {
    if (logger?.error !== undefined) {
      try {
        logger.error("permdock.otel", { cause: String(error) });
      } catch {
        // A throwing logger must never surface to decide.
      }
    }
  }
}

function omitPath(
  attributes: Record<string, unknown>,
  path: string,
): { readonly attributes: Record<string, unknown>; readonly matched: boolean } {
  if (Object.hasOwn(attributes, path)) {
    const next: Record<string, unknown> = {};
    for (const key of Object.keys(attributes)) {
      if (key !== path) {
        next[key] = attributes[key];
      }
    }
    return { attributes: next, matched: true };
  }
  const parts = path.split(".");
  if (parts.some((part) => FORBIDDEN.has(part))) {
    return { attributes, matched: false };
  }
  const [head, ...rest] = parts;
  if (
    head === undefined ||
    rest.length === 0 ||
    !Object.hasOwn(attributes, head)
  ) {
    return { attributes, matched: false };
  }
  const nested = attributes[head];
  if (nested === null || typeof nested !== "object") {
    return { attributes, matched: false };
  }
  // SAFETY: nested was checked to be a non-null object above; its values stay unknown.
  const child = omitPath(nested as Record<string, unknown>, rest.join("."));
  if (!child.matched) {
    return { attributes, matched: false };
  }
  return {
    attributes: { ...attributes, [head]: child.attributes },
    matched: true,
  };
}

/**
 * `error.type` for a decision that failed: a boundary validation failure
 * always, and the first denial reason when `errorOnDeny` marks every denial an
 * error.
 */
function errorType(
  event: DecisionEvent,
  options: OtelOptions,
): string | undefined {
  if (event.outcome !== "denied") {
    return undefined;
  }
  if (
    event.denials?.some((denial) => denial.reason === "validation") === true
  ) {
    return "validation";
  }
  return options.errorOnDeny === true ? event.denials?.[0]?.reason : undefined;
}

function attributesOf(
  event: DecisionEvent,
  options: OtelOptions,
  parent: OtelSpan | undefined,
): Record<string, unknown> {
  const extra =
    options.attributes === undefined ? {} : options.attributes(event);
  const actor = event.subject.actor;
  const scopes = event.subject.delegation?.scope
    ?.split(" ")
    .filter((scope) => scope !== "");
  const attributes = compact<Record<string, unknown>>({
    [USER_ID]: event.subject.principal?.id,
    [USER_ROLES]: event.subject.principal?.roles,
    [GEN_AI_AGENT_ID]: actor?.kind === "agent" ? actor.id : undefined,
    [GEN_AI_REQUEST_MODEL]:
      event.model ?? parent?.attributes?.[GEN_AI_REQUEST_MODEL],
    [ERROR_TYPE]: errorType(event, options),
    "permdock.outcome": event.outcome,
    "permdock.permission": event.permission,
    "permdock.scope": event.scope,
    "permdock.resource.type": event.resource.type,
    "permdock.resource.id": event.resource.id,
    "permdock.subject.id": event.subject.principal?.id,
    "permdock.actor.id": event.subject.actor?.id,
    "permdock.actor.kind": event.subject.actor?.kind,
    "permdock.support_session.id": event.subject.supportSession?.id,
    "permdock.delegation.scopes": scopes,
    "permdock.matched.role": event.matched?.role,
    "permdock.matched.name": event.matched?.name,
    "permdock.obligations": appObligationNames(event),
    "permdock.denials.count": event.denials?.length,
    "permdock.token": event.token,
    "permdock.validate": event.trusted ? "trusted" : "boundary",
    "permdock.adapter": event.adapter,
    "permdock.filter.total":
      event.counts === undefined
        ? undefined
        : event.counts.granted +
          event.counts.denied +
          event.counts.approvalRequired,
    "permdock.filter.kept": event.counts?.granted,
    "permdock.operation": event.toolCall?.operation,
    "permdock.run.id": event.toolCall?.runId,
    [GEN_AI_TOOL_NAME]:
      event.toolCall?.tool ??
      event.toolCall?.operation ??
      parent?.attributes?.[GEN_AI_TOOL_NAME],
    [GEN_AI_TOOL_CALL_ID]:
      event.toolCall?.toolCallId ?? parent?.attributes?.[GEN_AI_TOOL_CALL_ID],
    ...extra,
  });
  let redacted = attributes;
  const unmatched: string[] = [];
  for (const path of options.redact ?? []) {
    const result = omitPath(redacted, path);
    redacted = result.attributes;
    if (!result.matched) {
      unmatched.push(path);
    }
  }
  if (unmatched.length > 0) {
    safeCall(() => {
      options.logger?.warn(
        `permdock.otel unmatched redact: ${unmatched.join(", ")}`,
      );
    }, options.logger);
  }
  return redacted;
}

/** Epoch milliseconds with sub-millisecond precision, the OTel `TimeInput` form. */
function now(): number {
  return performance.timeOrigin + performance.now();
}

type Timing = { readonly start: number; readonly end: number };

function recordSignals(
  event: DecisionEvent,
  options: OtelOptions,
  api: OtelApi | undefined,
  timing: Timing | undefined,
): void {
  const parent = api?.trace.getActiveSpan?.();
  const attributes = attributesOf(event, options, parent);
  if (options.logger !== undefined) {
    safeCall(() => {
      options.logger?.info("permdock.decision", attributes);
    }, options.logger);
  }
  if (api === undefined) {
    return;
  }
  const name = options.tracer ?? "permdock";
  const tracer = api.trace.getTracer(name);
  const span = tracer.startSpan(
    "permdock.decide",
    timing === undefined ? undefined : { startTime: timing.start },
  );
  if (span.isRecording?.() === false) {
    safeCall(() => {
      options.logger?.warn(
        "permdock.otel: @opentelemetry/api is present but no provider is registered",
      );
    }, options.logger);
  }
  span.setAttributes?.(attributes);
  if (event.outcome === "denied") {
    span.addEvent?.(
      "permdock.denied",
      compact({
        role: event.denials?.map((denial) => denial.role ?? ""),
        reason: event.denials?.map((denial) => denial.reason),
        alternatives: event.alternatives,
      }),
    );
    if (
      event.denials?.some((denial) => denial.reason === "validation") === true
    ) {
      span.recordException?.(new Error("validation"));
    }
    if (options.errorOnDeny === true) {
      span.setStatus?.({ code: SPAN_STATUS_ERROR });
    }
  }
  span.end?.(timing?.end);
  const meter = api.metrics?.getMeter(name);
  const counterAttrs = compact<Record<string, unknown>>({
    "permdock.outcome": event.outcome,
    "permdock.permission": event.permission,
    "permdock.adapter": event.adapter,
  });
  meter?.createCounter("permdock.decisions").add(1, counterAttrs);
  if (timing !== undefined) {
    meter
      ?.createHistogram("permdock.decide.duration", { unit: "s" })
      .record((timing.end - timing.start) / 1000, counterAttrs);
  }
}

function listen(
  permdock: PermDock,
  options: OtelOptions,
  api: OtelApi | undefined,
  startedAt: () => number | undefined,
): () => void {
  return permdock.on("decision", (payload) => {
    const end = now();
    const start = startedAt();
    // SAFETY: the instance emits a DecisionEvent as the payload of every 'decision' event.
    const event = payload as DecisionEvent;
    let timing: Timing | undefined;
    if (start !== undefined) {
      timing = { start, end };
    } else if (event.durationMs !== undefined) {
      timing = { start: end - event.durationMs, end };
    }
    safeCall(() => {
      recordSignals(event, options, api, timing);
    }, options.logger);
  });
}

/**
 * Listens on one instance. Uses `DecisionEvent.durationMs` when present; use
 * `withOtel` to also cover `tenant()` and `team()` derived instances.
 */
export function instrument(
  permdock: PermDock,
  options: OtelOptions = {},
): () => void {
  return listen(permdock, options, resolveApi(options.api), () => undefined);
}

function instrumented<V extends PolicyVocabulary>(
  permdock: PermDock<V>,
  options: OtelOptions,
  api: OtelApi | undefined,
): PermDock<V> {
  return wrapPermDock(permdock, (inner) => {
    let started: number | undefined;
    listen(inner, options, api, () => started);
    const timed =
      <TArgs extends unknown[], TResult>(
        fn: (...args: TArgs) => TResult,
      ): ((...args: TArgs) => TResult) =>
      (...args: TArgs): TResult => {
        const outer = started === undefined;
        if (outer) {
          started = now();
        }
        try {
          return fn(...args);
        } finally {
          if (outer) {
            started = undefined;
          }
        }
      };
    // SAFETY: timed() forwards its arguments and result unchanged; the casts restore the overloads.
    return {
      can: timed(inner.can) as PermDock<V>["can"],
      decide: timed(inner.decide) as PermDock<V>["decide"],
      assert: timed(inner.assert) as PermDock<V>["assert"],
      explain: timed(inner.explain) as PermDock<V>["explain"],
      filter: timed(inner.filter) as PermDock<V>["filter"],
      pick: timed(inner.pick) as PermDock<V>["pick"],
      actions: timed(inner.actions),
    };
  });
}

/**
 * Structural shape of a workflow PermDock whose `getPermDock(ticket)` is
 * traced.
 */
export type OtelWorkflowLike<V extends PolicyVocabulary = PolicyVocabulary> = {
  readonly getPermDock: (ticket: string) => Promise<PermDock<V>>;
};

function isWorkflowLike<V extends PolicyVocabulary>(
  value: PermDock<V> | OtelWorkflowLike<V>,
): value is OtelWorkflowLike<V> {
  return (
    "getPermDock" in value &&
    typeof Reflect.get(value, "getPermDock") === "function"
  );
}

function instrumentedWorkflow<
  V extends PolicyVocabulary,
  TWorkflow extends OtelWorkflowLike<V>,
>(
  workflow: TWorkflow,
  options: OtelOptions,
  api: OtelApi | undefined,
): TWorkflow {
  const name = options.tracer ?? "permdock";

  const getPermDock = async (ticket: string): Promise<PermDock<V>> => {
    const start = now();
    let instance: PermDock<V>;
    let failed = false;
    try {
      instance = await workflow.getPermDock(ticket);
    } catch (error) {
      failed = true;
      const end = now();
      if (api !== undefined) {
        safeCall(() => {
          const span = api.trace
            .getTracer(name)
            .startSpan("permdock.workflow.get_permdock", { startTime: start });
          span.setAttributes?.({ "permdock.workflow.authenticated": false });
          span.recordException?.(error);
          span.setStatus?.({ code: SPAN_STATUS_ERROR });
          span.end?.(end);
          api.metrics
            ?.getMeter(name)
            .createHistogram("permdock.workflow.get_permdock.duration", {
              unit: "s",
            })
            .record((end - start) / 1000, {
              "permdock.workflow.authenticated": false,
            });
        }, options.logger);
      }
      throw error;
    }

    const end = now();
    const authenticated = instance.subject.principal !== null;
    if (api !== undefined && !failed) {
      safeCall(() => {
        const span = api.trace
          .getTracer(name)
          .startSpan("permdock.workflow.get_permdock", { startTime: start });
        span.setAttributes?.(
          compact<Record<string, unknown>>({
            "permdock.workflow.authenticated": authenticated,
            "permdock.subject.id": instance.subject.principal?.id,
          }),
        );
        span.end?.(end);
        api.metrics
          ?.getMeter(name)
          .createHistogram("permdock.workflow.get_permdock.duration", {
            unit: "s",
          })
          .record((end - start) / 1000, {
            "permdock.workflow.authenticated": authenticated,
          });
      }, options.logger);
    }

    return instrumented(instance, options, api);
  };

  return Object.freeze({ ...workflow, getPermDock });
}

/**
 * Returns an instrumented instance or workflow adapter: timed spans and
 * histograms, derived instances and `getPermDock(ticket)` included.
 */
export function withOtel<V extends PolicyVocabulary = PolicyVocabulary>(
  permdock: PermDock<V>,
  options?: OtelOptions,
): PermDock<V>;
export function withOtel<
  V extends PolicyVocabulary = PolicyVocabulary,
  TWorkflow extends OtelWorkflowLike<V> = OtelWorkflowLike<V>,
>(workflow: TWorkflow, options?: OtelOptions): TWorkflow;
export function withOtel<
  V extends PolicyVocabulary = PolicyVocabulary,
  TWorkflow extends OtelWorkflowLike<V> = OtelWorkflowLike<V>,
>(
  target: PermDock<V> | TWorkflow,
  options: OtelOptions = {},
): PermDock<V> | TWorkflow {
  const api = resolveApi(options.api);
  if (isWorkflowLike(target)) {
    return instrumentedWorkflow(target, options, api);
  }
  return instrumented(target, options, api);
}
