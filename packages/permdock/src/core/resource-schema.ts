import type { ResourceNode } from "./permission-types.ts";

import { isRecord } from "./compact.ts";
import { isForbiddenKey, splitPath } from "./paths.ts";

/**
 * The JSON Schema (draft 2020-12) of a resource's row, from
 * `~standard.jsonSchema` of its Standard Schema; `null` when the schema does
 * not provide one.
 */
export function resourceJsonSchema(node: ResourceNode): unknown {
  // SAFETY: every member is optional and checked with ?. and typeof before output() is called.
  const schema = node.schema as
    | {
        readonly "~standard"?: {
          readonly jsonSchema?: {
            readonly output?: (options: { readonly target: string }) => unknown;
          };
        };
      }
    | undefined;
  const output = schema?.["~standard"]?.jsonSchema?.output;
  if (typeof output !== "function") {
    return null;
  }
  try {
    return output({ target: "draft-2020-12" });
  } catch {
    return null;
  }
}

function isTemporal(property: unknown): boolean {
  if (!isRecord(property)) {
    return false;
  }
  // SAFETY: find(Array.isArray) returns an array or undefined; its items stay unknown.
  const variants = [property["anyOf"], property["oneOf"]].find(
    Array.isArray,
  ) as readonly unknown[] | undefined;
  if (variants !== undefined) {
    const present = variants.filter(
      (item) => !(isRecord(item) && item["type"] === "null"),
    );
    return present.length === 1 && isTemporal(present[0]);
  }
  const types = (
    Array.isArray(property["type"]) ? property["type"] : [property["type"]]
  ).filter((item) => item !== "null");
  return (
    types.length === 1 &&
    types[0] === "string" &&
    (property["format"] === "date-time" || property["format"] === "date")
  );
}

/**
 * Whether the schema's property at `path` is a `date-time` or `date` string;
 * `undefined` when the schema says nothing about properties, so a check has
 * nothing to hold a clock comparison against.
 */
export function isTemporalField(
  schema: unknown,
  path: string,
): boolean | undefined {
  if (!isRecord(schema) || !isRecord(schema["properties"])) {
    return undefined;
  }
  let node: unknown = schema;
  for (const segment of splitPath(path)) {
    const properties = isRecord(node) ? node["properties"] : undefined;
    if (isForbiddenKey(segment) || !isRecord(properties)) {
      return false;
    }
    node = Object.hasOwn(properties, segment) ? properties[segment] : undefined;
  }
  return isTemporal(node);
}
