import type {
  StandardJSONSchemaV1,
  StandardSchemaV1,
} from "@standard-schema/spec";

import type { Operation, OperationMeta } from "../core/operations.ts";

import { compact, isRecord } from "../core/compact.ts";

/** The names of the three discovery tools, on every adapter that has them. */
export const SEARCH_OPERATIONS = "search_operations";
export const DESCRIBE_OPERATION = "describe_operation";
export const CALL_OPERATION = "call_operation";

/**
 * A Standard Schema that also answers its JSON Schema: what MCP and the AI SDK
 * read.
 */
export type OperationToolSchema<T> = {
  readonly "~standard": StandardSchemaV1.Props<T, T> &
    StandardJSONSchemaV1.Props<T, T>;
};

export type SearchOperationsInput = {
  readonly query?: string;
  readonly limit?: number;
};
export type DescribeOperationInput = { readonly name: string };
export type CallOperationInput = {
  readonly name: string;
  readonly input?: unknown;
};

/** One `search_operations` match. */
export type OperationSummary = {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly risk?: OperationMeta["risk"];
  readonly effects?: OperationMeta["effects"];
  readonly tags?: OperationMeta["tags"];
};

export type SearchOperationsResult = {
  readonly operations: readonly OperationSummary[];
  /** Matches before `limit`. */
  readonly total: number;
};

/** What `describe_operation` answers. */
export type OperationDescription = OperationSummary & {
  readonly permission: string;
  readonly reversible?: boolean;
  readonly undoWindow?: number;
  readonly explanation?: OperationMeta["explanation"];
  /** The JSON Schema of `call_operation`'s `input` for this operation. */
  readonly inputSchema?: Readonly<Record<string, unknown>>;
};

const MAX_QUERY = 200;
const MAX_NAME = 200;
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 50;
const MAX_ISSUES = 5;

type Parsed<T> =
  | { readonly value: T }
  | { readonly message: string; readonly path?: string };

function schema<T>(
  json: Readonly<Record<string, unknown>>,
  parse: (value: Readonly<Record<string, unknown>>) => Parsed<T>,
): OperationToolSchema<T> {
  // A reader may add keywords to the schema it is given, so each gets a copy.
  const convert = (): Record<string, unknown> => structuredClone(json);
  return Object.freeze({
    "~standard": Object.freeze({
      version: 1 as const,
      vendor: "permdock",
      validate: (value: unknown): StandardSchemaV1.Result<T> => {
        const parsed = parse(isRecord(value) ? value : {});
        if ("value" in parsed) {
          return parsed;
        }
        return {
          issues: [
            compact({
              message: parsed.message,
              path: parsed.path === undefined ? undefined : [parsed.path],
            }),
          ],
        };
      },
      jsonSchema: Object.freeze({ input: convert, output: convert }),
    }),
  });
}

function nameOf(
  value: Readonly<Record<string, unknown>>,
): Parsed<{ readonly name: string }> {
  const { name } = value;
  return typeof name === "string" && name !== "" && name.length <= MAX_NAME
    ? { value: { name } }
    : { message: "name must be an operation name.", path: "name" };
}

const NAME = {
  type: "string",
  minLength: 1,
  maxLength: MAX_NAME,
  description: "An operation name from search_operations.",
} as const;

export const searchOperationsInput: OperationToolSchema<SearchOperationsInput> =
  schema(
    {
      type: "object",
      properties: {
        query: {
          type: "string",
          maxLength: MAX_QUERY,
          description:
            "Words to find in an operation's name, title, description or tags. Absent: every operation.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_LIMIT,
          description: `The most operations to return; ${DEFAULT_LIMIT} when absent.`,
        },
      },
      additionalProperties: false,
    },
    ({ query, limit }) => {
      if (
        query !== undefined &&
        (typeof query !== "string" || query.length > MAX_QUERY)
      ) {
        return {
          message: `query must be a string of at most ${MAX_QUERY} characters.`,
          path: "query",
        };
      }
      if (
        limit !== undefined &&
        (typeof limit !== "number" ||
          !Number.isInteger(limit) ||
          limit < 1 ||
          limit > MAX_LIMIT)
      ) {
        return {
          message: `limit must be a whole number from 1 to ${MAX_LIMIT}.`,
          path: "limit",
        };
      }
      return { value: compact({ query, limit }) };
    },
  );

export const describeOperationInput: OperationToolSchema<DescribeOperationInput> =
  schema(
    {
      type: "object",
      properties: { name: NAME },
      required: ["name"],
      additionalProperties: false,
    },
    nameOf,
  );

export const callOperationInput: OperationToolSchema<CallOperationInput> =
  schema(
    {
      type: "object",
      properties: {
        name: NAME,
        input: {
          description:
            "The operation's input, as the inputSchema describe_operation answers.",
        },
      },
      required: ["name"],
      additionalProperties: false,
    },
    (value) => {
      const named = nameOf(value);
      return "value" in named
        ? { value: compact({ name: named.value.name, input: value["input"] }) }
        : named;
    },
  );

function summaryOf(operation: Operation): OperationSummary {
  const { meta } = operation;
  return compact({
    name: operation.name,
    title: meta.title,
    description: meta.description,
    risk: meta.risk,
    effects: meta.effects,
    tags: meta.tags,
  });
}

function matches(operation: Operation, terms: readonly string[]): boolean {
  const { meta } = operation;
  const text = [
    operation.name,
    operation.name.replaceAll(/[_.-]+/gu, " "),
    meta.title,
    meta.description,
    ...(meta.tags ?? []),
  ]
    .join("\n")
    .toLowerCase();
  return terms.every((term) => text.includes(term));
}

/**
 * The `operations` every word of `query` occurs in, in the order given.
 * `operations` are the ones the caller may use: the filter runs before this.
 */
export function searchOperations(
  operations: readonly Operation[],
  input: SearchOperationsInput,
): SearchOperationsResult {
  const terms = (input.query ?? "")
    .toLowerCase()
    .split(/\s+/u)
    .filter((term) => term !== "");
  const found = operations.filter((operation) => matches(operation, terms));
  return {
    operations: found.slice(0, input.limit ?? DEFAULT_LIMIT).map(summaryOf),
    total: found.length,
  };
}

function jsonSchemaOf(
  inputSchema: StandardSchemaV1 | undefined,
): Readonly<Record<string, unknown>> | undefined {
  if (inputSchema === undefined) {
    return undefined;
  }
  // SAFETY: an optional read of Standard JSON Schema's jsonSchema; input is typeof-checked before the call.
  const converter = (
    inputSchema["~standard"] as {
      readonly jsonSchema?: { readonly input?: unknown };
    }
  ).jsonSchema?.input;
  if (typeof converter !== "function") {
    return undefined;
  }
  try {
    // SAFETY: typeof-checked above; the result is checked to be an object before use.
    const converted: unknown = (
      converter as (options: { readonly target: string }) => unknown
    )({ target: "draft-2020-12" });
    return isRecord(converted) ? converted : undefined;
  } catch {
    return undefined;
  }
}

/**
 * An operation's meta without `x`, its permission key and its input's JSON
 * Schema.
 */
export function describeOperation(
  operation: Operation,
  inputSchema: StandardSchemaV1 | undefined,
): OperationDescription {
  const { meta } = operation;
  return compact({
    ...summaryOf(operation),
    permission: operation.permission.key,
    reversible: meta.reversible,
    undoWindow: meta.undoWindow,
    explanation: meta.explanation,
    inputSchema: jsonSchemaOf(inputSchema),
  });
}

function pathOf(issue: StandardSchemaV1.Issue): string {
  return (issue.path ?? [])
    .map((segment) =>
      String(typeof segment === "object" ? segment.key : segment),
    )
    .join(".");
}

/**
 * `input` checked against the operation's `inputSchema`: the parsed value, or a
 * message a model can correct its call from. A schema that throws refuses.
 */
export async function parseOperationInput(
  name: string,
  inputSchema: StandardSchemaV1 | undefined,
  input: unknown,
): Promise<
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly message: string }
> {
  if (inputSchema === undefined) {
    return { ok: true, value: input };
  }
  let result: StandardSchemaV1.Result<unknown>;
  try {
    result = await inputSchema["~standard"].validate(input);
  } catch {
    return {
      ok: false,
      message: `Invalid input for ${name}: it could not be checked.`,
    };
  }
  if (result.issues === undefined) {
    return { ok: true, value: result.value };
  }
  const issues = result.issues.slice(0, MAX_ISSUES).map((issue) => {
    const path = pathOf(issue);
    return path === "" ? issue.message : `${path}: ${issue.message}`;
  });
  return {
    ok: false,
    message: `Invalid input for ${name}: ${issues.join("; ")}. Call ${DESCRIBE_OPERATION} for its inputSchema.`,
  };
}

/** What every adapter answers for a name it does not list. */
export function unknownOperation(): string {
  return `Unknown operation. Call ${SEARCH_OPERATIONS} for the operations you may use.`;
}
