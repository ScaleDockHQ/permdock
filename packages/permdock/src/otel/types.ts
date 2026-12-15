import type { DecisionEvent } from "../core/event-types.ts";
import type { PermDock } from "../core/permdock.ts";
import type { PolicyVocabulary } from "../core/policy-types.ts";

/**
 * The release of the OpenTelemetry GenAI semantic conventions the `gen_ai.*`
 * names follow. They have their own repository and version since 1.42 of the
 * core conventions.
 */
export const GENAI_SEMCONV_PIN = "0.1.0";
export const GEN_AI_TOOL_NAME = "gen_ai.tool.name";
export const GEN_AI_TOOL_CALL_ID = "gen_ai.tool.call.id";
export const GEN_AI_AGENT_ID = "gen_ai.agent.id";
export const GEN_AI_REQUEST_MODEL = "gen_ai.request.model";
export const USER_ID = "user.id";
export const USER_ROLES = "user.roles";
export const ERROR_TYPE = "error.type";

export type StructuralLogger = {
  readonly debug?: (
    message: string,
    attributes?: Record<string, unknown>,
  ) => void;
  readonly info: (
    message: string,
    attributes?: Record<string, unknown>,
  ) => void;
  readonly warn: (
    message: string,
    attributes?: Record<string, unknown>,
  ) => void;
  readonly error?: (
    message: string,
    attributes?: Record<string, unknown>,
  ) => void;
};

export type OtelSpan = {
  readonly setAttribute?: (key: string, value: unknown) => void;
  readonly setAttributes?: (attributes: Record<string, unknown>) => void;
  readonly addEvent?: (
    name: string,
    attributes?: Record<string, unknown>,
  ) => void;
  readonly recordException?: (error: unknown) => void;
  readonly setStatus?: (status: { readonly code: number }) => void;
  readonly end?: (endTime?: number) => void;
  readonly isRecording?: () => boolean;
  readonly attributes?: Record<string, unknown>;
};

export type OtelTracer = {
  readonly startSpan: (
    name: string,
    options?: { readonly startTime?: number },
  ) => OtelSpan;
};

export type OtelCounter = {
  readonly add: (value: number, attributes?: Record<string, unknown>) => void;
};

export type OtelHistogram = {
  readonly record: (
    value: number,
    attributes?: Record<string, unknown>,
  ) => void;
};

export type OtelMeter = {
  readonly createCounter: (name: string) => OtelCounter;
  readonly createHistogram: (
    name: string,
    options?: { readonly unit?: string; readonly description?: string },
  ) => OtelHistogram;
};

export type OtelApi = {
  readonly trace: {
    readonly getTracer: (name: string) => OtelTracer;
    readonly getActiveSpan?: () => OtelSpan | undefined;
  };
  readonly metrics?: { readonly getMeter: (name: string) => OtelMeter };
};

export type OtelOptions = {
  readonly tracer?: string;
  readonly logger?: StructuralLogger;
  readonly attributes?: (event: DecisionEvent) => Record<string, unknown>;
  readonly redact?: readonly string[];
  readonly errorOnDeny?: boolean;
  readonly api?: OtelApi;
};

/**
 * An adapter's `otel` option: wraps each request-scoped instance, usually
 * `(permdock) => withOtel(permdock, options)` from `permdock/otel`, so an app
 * without it does not bundle the instrumentation.
 */
export type OtelWrap = <V extends PolicyVocabulary>(
  permdock: PermDock<V>,
) => PermDock<V>;
