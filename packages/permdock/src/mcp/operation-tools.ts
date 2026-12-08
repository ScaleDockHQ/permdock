import type { StandardSchemaV1 } from "@standard-schema/spec";

import type { Operation } from "../core/operations.ts";
import type { McpChecks } from "./call-check.ts";

import {
  CALL_OPERATION,
  callOperationInput,
  DESCRIBE_OPERATION,
  describeOperation,
  describeOperationInput,
  parseOperationInput,
  SEARCH_OPERATIONS,
  searchOperations,
  searchOperationsInput,
  unknownOperation,
} from "../agent/operation-tools.ts";
import { isRecord } from "../core/compact.ts";
import { guard, single, visible } from "./call-check.ts";
import { contextOf } from "./mcp-auth.ts";
import { toolRefusal } from "./refusals.ts";

type Handler = (...params: unknown[]) => unknown;

/** What the discovery tools read from the guarded server they are added to. */
export type OperationToolsHost<TRegistered> = {
  readonly checks: McpChecks;
  readonly capabilities: () => unknown;
  /** The guarded `registerTool`. */
  readonly registerTool: (
    name: string,
    config: Readonly<Record<string, unknown>>,
    handler: Handler,
  ) => TRegistered;
  /** `enforce: 'procedure'`, where a tool's procedure decides and no guard runs. */
  readonly procedure: boolean;
};

type OperationTool = {
  readonly inputSchema: StandardSchemaV1 | undefined;
  readonly handler: Handler;
};

function result(value: unknown): unknown {
  return {
    content: [{ type: "text", text: JSON.stringify(value) }],
    structuredContent: value,
  };
}

function failed(text: string): unknown {
  return { content: [{ type: "text", text }], isError: true };
}

function toolsOf(
  operations: Readonly<Record<string, Operation>>,
  given: unknown,
): ReadonlyMap<string, OperationTool> {
  if (!isRecord(given)) {
    throw new TypeError(
      "permdock/mcp: registerOperationTools takes a map of operation name to { inputSchema?, handler }.",
    );
  }
  const tools = new Map<string, OperationTool>();
  for (const [name, entry] of Object.entries(given)) {
    if (!Object.hasOwn(operations, name)) {
      throw new TypeError(
        `permdock/mcp: registerOperationTools names ${name}, which the operations option does not list.`,
      );
    }
    const handler = isRecord(entry) ? entry["handler"] : undefined;
    const inputSchema = isRecord(entry) ? entry["inputSchema"] : undefined;
    if (
      typeof handler !== "function" ||
      (inputSchema !== undefined &&
        (!isRecord(inputSchema) || !isRecord(inputSchema["~standard"])))
    ) {
      throw new TypeError(
        `permdock/mcp: registerOperationTools needs ${name} to be { inputSchema?, handler }, with a Standard Schema as inputSchema.`,
      );
    }
    tools.set(name, {
      // SAFETY: typeof-checked above; Handler takes any arguments.
      handler: handler as Handler,
      // SAFETY: checked above to carry a "~standard" object, which is all a Standard Schema declares.
      inputSchema: inputSchema as StandardSchemaV1 | undefined,
    });
  }
  return tools;
}

/**
 * Registers `search_operations`, `describe_operation` and `call_operation` on a
 * guarded server. The first two answer only the operations `tools/list` would
 * show the caller; the third runs the operation's handler behind the check a
 * tool registered with `operation` gets.
 */
export function registerOperationTools<TRegistered>(
  host: OperationToolsHost<TRegistered>,
  given: unknown,
): Readonly<
  Record<
    | typeof CALL_OPERATION
    | typeof DESCRIBE_OPERATION
    | typeof SEARCH_OPERATIONS,
    TRegistered
  >
> {
  const { checks } = host;
  if (host.procedure) {
    throw new TypeError(
      "permdock/mcp: registerOperationTools needs the guard to decide; with enforce: 'procedure' the procedure does.",
    );
  }
  const { operations } = checks.options;
  if (operations === undefined) {
    throw new TypeError(
      "permdock/mcp: registerOperationTools needs the operations option.",
    );
  }
  const tools = toolsOf(operations, given);
  const names = [...tools.keys()];
  const operationOf = (name: string): Operation | undefined =>
    tools.has(name) ? operations[name] : undefined;

  /** The operations `tools/list` would show this caller, were each a tool. */
  const shown = (context: unknown): Promise<ReadonlySet<string>> =>
    visible(
      checks,
      contextOf(context),
      (name) => single(operationOf(name)?.permission),
      names,
      undefined,
      true,
    );

  const search = host.registerTool(
    SEARCH_OPERATIONS,
    {
      permission: null,
      title: "Search operations",
      description:
        "Lists the operations you may call, optionally those matching a query. Call describe_operation for one operation's input.",
      inputSchema: searchOperationsInput,
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (args: unknown, context: unknown) => {
      const allowed = await shown(context);
      return result(
        searchOperations(
          names
            .filter((name) => allowed.has(name))
            .flatMap((name) => operationOf(name) ?? []),
          // SAFETY: the SDK validated args against searchOperationsInput before the handler ran.
          args as Parameters<typeof searchOperations>[1],
        ),
      );
    },
  );

  const describe = host.registerTool(
    DESCRIBE_OPERATION,
    {
      permission: null,
      title: "Describe an operation",
      description:
        "Answers what one operation does, its risk and the JSON Schema of its input.",
      inputSchema: describeOperationInput,
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (args: unknown, context: unknown) => {
      const name = isRecord(args) ? args["name"] : undefined;
      const operation =
        typeof name === "string" ? operationOf(name) : undefined;
      if (
        operation === undefined ||
        !(await shown(context)).has(operation.name)
      ) {
        return failed(unknownOperation());
      }
      return result(
        describeOperation(operation, tools.get(operation.name)?.inputSchema),
      );
    },
  );

  const call = host.registerTool(
    CALL_OPERATION,
    {
      permission: null,
      title: "Call an operation",
      description:
        "Runs one operation by name with the input describe_operation specifies. The call is checked as a direct call is, and may need an approval.",
      inputSchema: callOperationInput,
    },
    async (args: unknown, context: unknown) => {
      const name = isRecord(args) ? args["name"] : undefined;
      const tool = typeof name === "string" ? tools.get(name) : undefined;
      const operation =
        typeof name === "string" ? operationOf(name) : undefined;
      if (tool === undefined || operation === undefined) {
        return failed(unknownOperation());
      }
      // Without inputSchema nothing validated the input, so neither the loader nor the handler reads it.
      const typed = tool.inputSchema !== undefined;
      const parsed = await parseOperationInput(
        operation.name,
        tool.inputSchema,
        isRecord(args) ? args["input"] : undefined,
      );
      if (!parsed.ok) {
        return failed(parsed.message);
      }
      const named = (): string => operation.name;
      const guarded = guard(
        checks,
        operation.permission,
        operation.data,
        tool.handler,
        (params) => (typed ? [params[0]] : []),
        toolRefusal,
        {
          capabilities: host.capabilities,
          tool: named,
          name: named,
          operation,
        },
      );
      return guarded(typed ? parsed.value : undefined, context);
    },
  );

  return Object.freeze({
    [SEARCH_OPERATIONS]: search,
    [DESCRIBE_OPERATION]: describe,
    [CALL_OPERATION]: call,
  });
}
