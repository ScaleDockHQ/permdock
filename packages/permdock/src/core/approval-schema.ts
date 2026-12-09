import type { JsonSchemaNode } from "./json-schema.ts";

const seconds: JsonSchemaNode = { type: "integer", minimum: 1 };
const escalation: JsonSchemaNode = {
  type: "object",
  required: ["after", "to"],
  properties: { after: seconds, to: {} },
};

/**
 * A stored approval requirement, as the catalog, a pushed policy and an
 * approval request's `approvers` carry it. The object is closed and `mode` is
 * only `confirm` or `authorize`, so any other shape fails closed.
 */
export const approvalRequirementSchema: JsonSchemaNode = {
  type: "object",
  additionalProperties: false,
  properties: {
    by: {},
    combine: { enum: ["any", "all", "sequential"] },
    mode: {
      description: "confirm or authorize.",
      enum: ["confirm", "authorize"],
    },
    stages: {
      type: "array",
      items: {
        type: "object",
        required: ["by"],
        properties: {
          by: {},
          quorum: { type: "integer", minimum: 1 },
          escalation,
        },
      },
    },
    fallback: {
      description:
        "confirm lets the request's principal approve while no other eligible approver exists.",
      const: "confirm",
    },
    staleOn: { const: "resource-change" },
    excludes: {
      description:
        "relation() selectors whose holders on the row never approve the request.",
      type: "array",
      minItems: 1,
      items: {
        type: "object",
        required: ["kind", "resource", "relation"],
        properties: {
          kind: { const: "relation" },
          resource: { type: "string" },
          relation: { type: "string" },
          through: {},
          depth: { type: "integer", minimum: 0 },
        },
      },
    },
    quorum: { type: "integer", minimum: 1 },
    ttl: seconds,
    escalation,
  },
};

/** A grant's `approval`: `"human"` or an approval requirement. */
export const approvalOptionSchema: JsonSchemaNode = {
  oneOf: [{ const: "human" }, approvalRequirementSchema],
};
