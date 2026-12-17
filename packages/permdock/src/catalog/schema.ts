import type { JsonSchemaNode } from "../core/json-schema.ts";

import { approvalOptionSchema } from "../core/approval-schema.ts";
import { freezeDeep } from "../core/freeze.ts";
import { RFC3339_PATTERN } from "../core/time.ts";

/** The keywords `catalogSchema` uses, which `checkSchema` interprets. */
export type CatalogSchemaNode = JsonSchemaNode;

const name = { type: "string", pattern: "^[a-z][a-z0-9_]*$" } as const;
const instant = {
  type: "string",
  format: "date-time",
  pattern: RFC3339_PATTERN,
} as const;
const seconds = { type: "integer", minimum: 1 } as const;
const validity = {
  type: "object",
  properties: { from: instant, until: instant },
} as const;
const strings = { type: "array", items: { type: "string" } } as const;
const sentence = { type: "string", minLength: 1 } as const;
const approval = approvalOptionSchema;

/** `schemas/catalog-v2.json`; a test keeps the two equal. */
export const catalogSchema: CatalogSchemaNode = freezeDeep({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://permdock.com/schemas/catalog-v2.json",
  type: "object",
  required: [
    "$schema",
    "version",
    "generatedAt",
    "generator",
    "resources",
    "permissions",
  ],
  properties: {
    $schema: { type: "string" },
    version: { const: 2 },
    generatedAt: { type: "string" },
    generator: { type: "string" },
    fingerprint: { type: "string" },
    resources: {
      type: "object",
      additionalProperties: {
        type: "object",
        required: ["id", "schema"],
        properties: {
          id: { type: "string" },
          schema: {},
          definedIn: { type: "string" },
          parent: {
            type: "object",
            required: ["field", "resource"],
            properties: {
              field: { type: "string" },
              resource: { type: "string" },
            },
          },
          links: {
            type: "object",
            additionalProperties: {
              type: "object",
              required: ["field", "resource"],
              properties: {
                field: { type: "string" },
                resource: { type: "string" },
              },
            },
          },
          disclosure: { const: "hide" },
          audit: {
            type: "object",
            required: ["reads", "purposes"],
            properties: {
              reads: { const: "logged" },
              purposes: { ...strings, minItems: 1 },
            },
          },
          self: { const: true },
          relations: { type: "object" },
          version: { type: "string" },
          restricted: { type: "string" },
          restrictedStops: strings,
          meta: { type: "object" },
        },
      },
    },
    roles: {
      type: "array",
      items: {
        type: "object",
        required: ["key"],
        properties: {
          key: { type: "string" },
          on: name,
          assignable: { type: "boolean" },
          min: { type: "integer", minimum: 1 },
          max: { type: "integer", minimum: 1 },
          transferOnly: { const: true },
          assigns: strings,
          for: strings,
          exclusiveWith: strings,
          audience: { type: "string" },
          activation: {
            type: "object",
            required: ["justification"],
            properties: {
              maxDuration: seconds,
              justification: { enum: ["required", "optional"] },
              approval: { type: "boolean" },
              assurance: { type: "object" },
            },
          },
          supportAccess: {
            type: "object",
            required: ["actorRequired", "group", "durations"],
            properties: {
              actorRequired: { type: "boolean" },
              group: { type: "string" },
              durations: { type: "array", items: seconds },
            },
          },
        },
      },
    },
    scopes: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "key"],
        properties: {
          name,
          key: { type: "string" },
          within: { type: "string" },
        },
      },
    },
    plans: {
      type: "array",
      items: {
        type: "object",
        required: ["key"],
        properties: { key: { type: "string" } },
      },
    },
    permissions: {
      type: "array",
      items: {
        type: "object",
        required: [
          "key",
          "scope",
          "resource",
          "action",
          "arity",
          "meta",
          "usages",
          "rowConditions",
        ],
        properties: {
          key: { type: "string" },
          scope: { type: "string" },
          resource: { type: "string" },
          action: { type: "string" },
          arity: { enum: ["instance", "collection"] },
          meta: { type: "object" },
          usages: {
            type: "array",
            items: {
              type: "object",
              required: ["file", "line", "call"],
              properties: {
                file: { type: "string" },
                line: { type: "integer", minimum: 0 },
                call: { type: "string" },
              },
            },
          },
          renamedFrom: strings,
          levels: strings,
          orderedLevels: { const: true },
          qualifier: { type: "string" },
          hostable: { const: true },
          answers: strings,
          from: strings,
          class: { type: "string" },
          rowConditions: { type: "boolean" },
          approvals: { type: "array", items: approval },
          breakGlass: {
            type: "object",
            required: ["overrides", "reason", "obligations"],
            properties: {
              overrides: strings,
              purpose: strings,
              reason: { type: "boolean" },
              maxDuration: seconds,
              obligations: strings,
            },
          },
        },
      },
    },
    grants: {
      type: "array",
      items: {
        type: "object",
        required: ["permission", "effect", "role", "to", "scope"],
        properties: {
          permission: { type: "string" },
          effect: { enum: ["allow", "deny"] },
          role: { oneOf: [{ type: "string" }, { const: null }] },
          to: {},
          scope: {
            oneOf: [
              { type: "string" },
              {
                type: "object",
                required: ["resource"],
                properties: { resource: { type: "string" } },
              },
            ],
          },
          where: {},
          check: {},
          approval,
          fields: strings,
          validity,
          name: { type: "string" },
          purpose: strings,
          requires: { oneOf: [{ type: "string" }, strings] },
          limit: {
            type: "object",
            required: ["count", "per"],
            properties: {
              count: { type: "integer", minimum: 1 },
              per: seconds,
              by: {
                enum: ["principal", "actor", "credential", "bot", "client"],
              },
              mode: { enum: ["hard", "soft"] },
            },
          },
          portable: { const: false },
          clock: { const: true },
          meta: { type: "object" },
        },
      },
    },
    delegations: {
      type: "array",
      items: {
        type: "object",
        required: ["from", "to", "permissions"],
        properties: {
          from: {},
          to: {
            type: "object",
            required: ["kind"],
            properties: {
              kind: { type: "string" },
              id: { type: "string" },
              client: { type: "string" },
            },
          },
          permissions: strings,
          validity,
        },
      },
    },
    operations: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "permission", "meta"],
        properties: {
          name: { type: "string", pattern: "^[A-Za-z0-9_.-]{1,128}$" },
          permission: { type: "string" },
          results: { type: "string" },
          meta: {
            type: "object",
            additionalProperties: false,
            properties: {
              risk: { enum: ["low", "medium", "high", "critical"] },
              effects: {
                type: "array",
                uniqueItems: true,
                items: {
                  enum: [
                    "read",
                    "write",
                    "delete",
                    "send",
                    "spend",
                    "external",
                  ],
                },
              },
              title: { type: "string", minLength: 1 },
              description: sentence,
              reversible: { type: "boolean" },
              undoWindow: seconds,
              explanation: {
                type: "object",
                additionalProperties: false,
                properties: {
                  intent: sentence,
                  impact: sentence,
                  data: sentence,
                  rollback: sentence,
                },
              },
              tags: { type: "array", uniqueItems: true, items: sentence },
              x: { type: "object" },
            },
          },
        },
      },
    },
    oauthScopes: {
      type: "array",
      items: {
        type: "object",
        required: ["scope", "permissions"],
        properties: {
          scope: { type: "string", minLength: 1 },
          permissions: strings,
        },
      },
    },
  },
});
