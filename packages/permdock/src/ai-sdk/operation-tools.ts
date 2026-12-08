import type { StandardSchemaV1 } from "@standard-schema/spec";

import type {
  CallOperationInput,
  DescribeOperationInput,
  OperationDescription,
  OperationToolSchema,
  SearchOperationsInput,
  SearchOperationsResult,
} from "../agent/operation-tools.ts";
import type { ToolMap } from "../agent/types.ts";
import type { Operation } from "../core/operations.ts";

import {
  CALL_OPERATION,
  callOperationInput,
  DESCRIBE_OPERATION,
  describeOperation,
  describeOperationInput,
  isRecord,
  parseOperationInput,
  SEARCH_OPERATIONS,
  searchOperations,
  searchOperationsInput,
  unknownOperation,
} from "../agent/kit.ts";

/**
 * What `call_operation` runs for one operation: an AI SDK tool fits. An
 * `inputSchema` is a Standard Schema; absent, the operation takes no input and
 * `execute` receives `undefined`.
 */
export type AiSdkOperationTool = {
  readonly inputSchema?: unknown;
  readonly execute?: (input: never, options: never) => unknown;
};

type DiscoveryTool<TInput, TOutput> = {
  readonly description: string;
  readonly inputSchema: OperationToolSchema<TInput>;
  readonly execute: (input: TInput, options?: unknown) => Promise<TOutput>;
};

/** The three discovery tools, as AI SDK tools. */
export type AiSdkOperationTools = {
  readonly search_operations: DiscoveryTool<
    SearchOperationsInput,
    SearchOperationsResult
  >;
  readonly describe_operation: DiscoveryTool<
    DescribeOperationInput,
    OperationDescription
  >;
  readonly call_operation: DiscoveryTool<CallOperationInput, unknown>;
};

type Runner = {
  readonly operation: Operation;
  readonly inputSchema: StandardSchemaV1 | undefined;
  readonly execute: (input: unknown, options: unknown) => unknown;
};

/** A `call_operation` call, resolved to the operation it names. */
export type OperationCall =
  | {
      readonly ok: true;
      readonly name: string;
      readonly input: unknown;
      readonly execute: Runner["execute"];
    }
  | { readonly ok: false; readonly message: string };

export type OperationRunners = {
  /** Whether `toolName` is one of the three discovery tools. */
  readonly discovers: (toolName: string) => boolean;
  /**
   * The operation a `call_operation` input names, with its `input` checked
   * against the operation's `inputSchema`.
   */
  readonly resolve: (input: unknown) => Promise<OperationCall>;
  readonly tools: (
    allowed: () => Promise<ReadonlySet<string>>,
  ) => AiSdkOperationTools;
};

const NAMES: ReadonlySet<string> = new Set([
  SEARCH_OPERATIONS,
  DESCRIBE_OPERATION,
  CALL_OPERATION,
]);

function isStandardSchema(value: unknown): value is StandardSchemaV1 {
  return (
    isRecord(value) &&
    isRecord(value["~standard"]) &&
    typeof value["~standard"]["validate"] === "function"
  );
}

function runnerOf(name: string, operations: ToolMap, tool: unknown): Runner {
  const binding = Object.hasOwn(operations, name)
    ? operations[name]
    : undefined;
  if (binding === undefined) {
    throw new TypeError(
      `permdock/ai-sdk: operationTools names ${name}, which the operations option does not list.`,
    );
  }
  const execute = isRecord(tool) ? tool["execute"] : undefined;
  if (typeof execute !== "function") {
    throw new TypeError(
      `permdock/ai-sdk: operationTools.${name} needs an execute function.`,
    );
  }
  const inputSchema = isRecord(tool) ? tool["inputSchema"] : undefined;
  if (inputSchema !== undefined && !isStandardSchema(inputSchema)) {
    throw new TypeError(
      `permdock/ai-sdk: operationTools.${name}.inputSchema must be a Standard Schema; a jsonSchema() or lazy schema is not supported.`,
    );
  }
  return {
    operation: { ...binding, name, meta: binding.meta ?? {} },
    inputSchema,
    // SAFETY: typeof-checked above; the tool's own execute, which reads the input its inputSchema parsed.
    execute: execute as Runner["execute"],
  };
}

/**
 * The discovery tools over `given`, the `operationTools` option. `undefined`
 * when the option is absent: no tool name is then read as a discovery tool.
 */
export function operationRunners(
  operations: ToolMap,
  given: Readonly<Record<string, AiSdkOperationTool>> | undefined,
): OperationRunners | undefined {
  if (given === undefined) {
    return undefined;
  }
  if (!isRecord(given)) {
    throw new TypeError(
      "permdock/ai-sdk: operationTools must map an operation name to its tool.",
    );
  }
  const runners = new Map<string, Runner>();
  for (const [name, tool] of Object.entries(given)) {
    runners.set(name, runnerOf(name, operations, tool));
  }

  const resolve = async (input: unknown): Promise<OperationCall> => {
    const call = await callOperationInput["~standard"].validate(input);
    if (call.issues !== undefined) {
      return {
        ok: false,
        message: call.issues.map((issue) => issue.message).join(" "),
      };
    }
    const runner = runners.get(call.value.name);
    if (runner === undefined) {
      return { ok: false, message: unknownOperation() };
    }
    const parsed = await parseOperationInput(
      call.value.name,
      runner.inputSchema,
      call.value.input,
    );
    if (!parsed.ok) {
      return parsed;
    }
    return {
      ok: true,
      name: call.value.name,
      // Without inputSchema nothing validated the input, so neither the loader nor execute reads it.
      input: runner.inputSchema === undefined ? undefined : parsed.value,
      execute: runner.execute,
    };
  };

  const tools = (
    allowed: () => Promise<ReadonlySet<string>>,
  ): AiSdkOperationTools => {
    const shown = async (): Promise<readonly Runner[]> => {
      const names = await allowed();
      return [...runners.values()].filter((runner) =>
        names.has(runner.operation.name),
      );
    };
    return Object.freeze({
      [SEARCH_OPERATIONS]: Object.freeze({
        description:
          "Finds the operations you may call, by words in their name, title, description or tags.",
        inputSchema: searchOperationsInput,
        execute: async (
          input: SearchOperationsInput,
        ): Promise<SearchOperationsResult> => {
          const parsed =
            await searchOperationsInput["~standard"].validate(input);
          if (parsed.issues !== undefined) {
            throw new TypeError(
              parsed.issues.map((issue) => issue.message).join(" "),
            );
          }
          return searchOperations(
            (await shown()).map((runner) => runner.operation),
            parsed.value,
          );
        },
      }),
      [DESCRIBE_OPERATION]: Object.freeze({
        description:
          "Answers what one operation does, its risk and the JSON Schema of its input.",
        inputSchema: describeOperationInput,
        execute: async (
          input: DescribeOperationInput,
        ): Promise<OperationDescription> => {
          const parsed =
            await describeOperationInput["~standard"].validate(input);
          const name =
            parsed.issues === undefined ? parsed.value.name : undefined;
          const runner = (await shown()).find(
            (candidate) => candidate.operation.name === name,
          );
          if (runner === undefined) {
            throw new TypeError(unknownOperation());
          }
          return describeOperation(runner.operation, runner.inputSchema);
        },
      }),
      [CALL_OPERATION]: Object.freeze({
        description:
          "Runs one operation by name with the input describe_operation specifies. The call is checked as a direct call is, and may need an approval.",
        inputSchema: callOperationInput,
        execute: async (
          input: CallOperationInput,
          options?: unknown,
        ): Promise<unknown> => {
          const call = await resolve(input);
          if (!call.ok) {
            throw new TypeError(call.message);
          }
          // toolApproval decided this call; an operation the caller cannot use at all never runs without it either.
          if (!(await allowed()).has(call.name)) {
            throw new TypeError(unknownOperation());
          }
          return call.execute(call.input, options);
        },
      }),
    });
  };

  return { discovers: (toolName) => NAMES.has(toolName), resolve, tools };
}
