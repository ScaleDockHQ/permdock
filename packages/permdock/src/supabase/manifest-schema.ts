import type { JsonSchemaNode } from "../core/json-schema.ts";

import { freezeDeep } from "../core/freeze.ts";

/**
 * `schemas/supabase-manifest-v2.json`, which `parseSupabaseManifest` checks
 * against; a test keeps the two equal.
 */
export const supabaseManifestSchema: JsonSchemaNode = freezeDeep({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://permdock.com/schemas/supabase-manifest-v2.json",
  title: "PermDock Supabase hook manifest v2",
  description:
    "What `permdock supabase inspect --json` prints and `--out` writes: the generated hook, the SQL helpers, the claims, the membership sources and the columns that decide them. Fields are only added within v2.",
  type: "object",
  required: [
    "$schema",
    "version",
    "helpers",
    "tenantClaim",
    "rls",
    "decidingColumns",
    "markers",
    "requires",
    "names",
    "fixtureRoles",
  ],
  properties: {
    $schema: {
      const: "https://permdock.com/schemas/supabase-manifest-v2.json",
    },
    version: { const: 2 },
    hook: {
      type: "object",
      required: ["schema", "function", "out", "activeFrom"],
      properties: {
        schema: { $ref: "#/$defs/identifier" },
        function: { const: "custom_access_token_hook" },
        out: { type: "string" },
        schemas: {
          enum: ["pg-delta", "migra", "migrations"],
          description:
            "How the project turns SQL into migrations: pg-delta (supabase db schema declarative sync), migra (supabase db diff) or hand-written migrations. Absent means pg-delta.",
        },
        before: {
          type: "array",
          items: {
            type: "string",
            pattern: "^[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*$",
          },
        },
        activeFrom: {
          description:
            "Where the hook reads the active first-scope id (supabase.hook.activeFrom): an app_metadata key, or a column of a table joined on id.",
          oneOf: [
            {
              type: "object",
              required: ["appMetadata"],
              additionalProperties: false,
              properties: { appMetadata: { type: "string" } },
            },
            {
              type: "object",
              required: ["table", "column", "id"],
              additionalProperties: false,
              properties: {
                table: { type: "string" },
                column: { type: "string" },
                id: { type: "string" },
              },
            },
          ],
        },
        activeTenant: {
          const: "request",
          description:
            "The app resolves the active tenant per request (supabase.hook.activeTenant), which better-supabase reads as activeOrganizationFrom: resolver.",
        },
      },
    },
    helpers: {
      type: "object",
      required: ["schema", "functions"],
      properties: {
        schema: { $ref: "#/$defs/identifier" },
        functions: { type: "array", items: { $ref: "#/$defs/helperName" } },
      },
    },
    tenantClaim: { $ref: "#/$defs/identifier" },
    budget: {
      type: "object",
      required: ["bytes", "measure"],
      properties: {
        bytes: { type: "integer", minimum: 1 },
        measure: { type: "string" },
      },
    },
    claims: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "source", "budget"],
        properties: {
          name: { $ref: "#/$defs/identifier" },
          source: {
            type: "string",
            pattern:
              "^(permdock|[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*)$",
          },
          budget: { type: "boolean" },
        },
      },
    },
    authzVersion: { type: "boolean" },
    project: {
      description:
        "Where `permdock.config.ts` sits, relative to the directory that holds `supabase/`, such as `packages/identity`. `permdock supabase inspect` adds it when the two differ.",
      type: "object",
      required: ["dir"],
      additionalProperties: false,
      properties: { dir: { type: "string", minLength: 1 } },
    },
    managementApi: {
      description:
        "The Management API fields that make a hosted project call the generated hook, as `permdock supabase inspect` prints and `--out` writes them.",
      type: "object",
      required: [
        "hook_custom_access_token_enabled",
        "hook_custom_access_token_uri",
        "jwt_exp",
      ],
      properties: {
        hook_custom_access_token_enabled: { const: true },
        hook_custom_access_token_uri: { type: "string" },
        jwt_exp: {
          description:
            "The access token lifetime in seconds: `[auth] jwt_expiry` of `supabase/config.toml`, or 3600 when it is unset.",
          type: "integer",
        },
      },
      additionalProperties: false,
    },
    authzVersionBump: {
      type: "object",
      required: ["schema", "function", "args"],
      properties: {
        schema: { $ref: "#/$defs/identifier" },
        function: { const: "permdock_bump_authz_version_for" },
        args: { const: "p_users uuid[]" },
      },
    },
    memberships: { type: "array", items: { $ref: "#/$defs/membership" } },
    rls: {
      type: "object",
      required: [
        "schema",
        "mode",
        "tenantClaim",
        "scopes",
        "helpers",
        "memberships",
        "customRoles",
        "tableReads",
        "sharedFunctions",
        "tenantPureHelpers",
        "permissionFilters",
      ],
      properties: {
        schema: { $ref: "#/$defs/identifier" },
        mode: { enum: ["jwt", "database"] },
        tenantClaim: { $ref: "#/$defs/identifier" },
        scopes: {
          type: "array",
          items: {
            type: "object",
            required: ["name", "type"],
            properties: {
              name: { type: "string", pattern: "^[a-z][a-z0-9_]*$" },
              type: { type: "string" },
              within: { type: "string", pattern: "^[a-z][a-z0-9_]*$" },
              manages: { type: "string", pattern: "^[a-z][a-z0-9_]*$" },
            },
          },
        },
        helpers: {
          type: "array",
          items: {
            type: "object",
            required: ["name", "args", "returns", "execute"],
            properties: {
              name: { $ref: "#/$defs/helperName" },
              args: { type: "string" },
              returns: { type: "string" },
              execute: {
                type: "array",
                items: {
                  enum: ["anon", "authenticated", "supabase_auth_admin"],
                },
              },
            },
          },
        },
        memberships: { type: "array", items: { $ref: "#/$defs/membership" } },
        customRoles: { type: "boolean" },
        customRoleTenant: { type: "string" },
        customRoleScope: {
          type: "object",
          required: ["table", "column"],
          additionalProperties: false,
          properties: {
            table: { type: "string" },
            column: { type: "string" },
            global: { type: "string" },
          },
        },
        roles: {
          type: "object",
          required: ["table", "user", "role"],
          additionalProperties: false,
          properties: {
            table: { type: "string" },
            user: { $ref: "#/$defs/column" },
            role: {
              oneOf: [
                { $ref: "#/$defs/role" },
                { type: "array", minItems: 2, items: { $ref: "#/$defs/role" } },
              ],
            },
          },
        },
        suspension: {
          type: "object",
          additionalProperties: false,
          properties: {
            users: { $ref: "#/$defs/activeRow" },
            scopes: {
              type: "object",
              additionalProperties: { $ref: "#/$defs/activeRow" },
            },
            memberships: {
              type: "object",
              required: ["keep"],
              additionalProperties: false,
              properties: {
                keep: {
                  description:
                    "The permission keys a membership whose disabledAt column is set still holds.",
                  type: "array",
                  items: { type: "string" },
                },
              },
            },
          },
        },
        assignments: {
          type: "object",
          required: ["tables"],
          additionalProperties: false,
          properties: { tables: { type: "array", items: { type: "string" } } },
        },
        supportSessions: {
          oneOf: [
            { const: "better-supabase" },
            {
              type: "object",
              required: ["table"],
              additionalProperties: false,
              properties: {
                table: { type: "string" },
                id: { $ref: "#/$defs/identifier" },
                endedAt: { $ref: "#/$defs/identifier" },
                expiresAt: { $ref: "#/$defs/identifier" },
              },
            },
          ],
        },
        tokenScopes: { type: "boolean" },
        tokenScopeClients: {
          description:
            "rls.tokenScopes.clients: the scopes each OAuth client_id may use, '*' for clients not named, true for every scope.",
          type: "object",
          additionalProperties: {
            oneOf: [
              { const: true },
              { type: "array", items: { type: "string", minLength: 1 } },
            ],
          },
        },
        plans: {
          description:
            "rls.plans: the table of the plans each tenant holds, and the helper that answers the caller's tenants holding a plan.",
          type: "object",
          required: ["table", "tenant", "plan", "function"],
          additionalProperties: false,
          properties: {
            table: { type: "string" },
            tenant: { $ref: "#/$defs/identifier" },
            plan: { $ref: "#/$defs/identifier" },
            expiresAt: { $ref: "#/$defs/identifier" },
            function: { $ref: "#/$defs/identifier" },
          },
        },
        fieldWrites: {
          description:
            "rls.fieldWrites: the tables whose field-write trigger refuses a change to a column the caller may not write, with those columns.",
          type: "array",
          items: {
            type: "object",
            required: ["table", "columns"],
            additionalProperties: false,
            properties: {
              table: { type: "string" },
              columns: { type: "array", items: { type: "string" } },
            },
          },
        },
        fieldViews: {
          description:
            "rls.fields: the tables clients read through a view that masks the columns the caller may not read.",
          type: "array",
          items: {
            type: "object",
            required: ["table", "view"],
            additionalProperties: false,
            properties: {
              table: { type: "string" },
              view: { type: "string" },
              fieldsColumn: { type: "string" },
            },
          },
        },
        loggedReads: {
          description:
            "Resources that log reads: no client role selects their table, and the function reads it and logs one row per record.",
          type: "array",
          items: {
            type: "object",
            required: ["table", "resource", "function", "permissions"],
            additionalProperties: false,
            properties: {
              table: { type: "string" },
              resource: { type: "string" },
              function: { type: "string" },
              permissions: { type: "array", items: { type: "string" } },
            },
          },
        },
        tableReads: {
          description:
            "Whether every holder of a table's select permissions in a tenant reads the same rows, from the select policies the schema files, migrations and rls.out leave defined; empty when they create no table.",
          type: "array",
          items: {
            type: "object",
            required: ["table", "share"],
            additionalProperties: false,
            properties: {
              table: { type: "string" },
              share: { enum: ["tenant", "row"] },
              column: { type: "string" },
              permissions: { type: "array", items: { type: "string" } },
              rules: {
                type: "array",
                items: {
                  enum: [
                    "follows",
                    "via",
                    "walk",
                    "owner",
                    "condition",
                    "restrictive",
                    "fields",
                    "form",
                    "unknown",
                  ],
                },
              },
              tenantFor: { type: "array", items: { type: "string" } },
              reason: { type: "string" },
            },
          },
        },
        sharedFunctions: {
          description:
            "Functions better-supabase doctor BS430 accepts in a tenant fill: language sql, security invoker, stable or immutable, no caller identity, reading tenant tables only. Empty when tableReads is.",
          type: "array",
          items: {
            type: "object",
            required: ["function", "tables", "permissions"],
            additionalProperties: false,
            properties: {
              function: { type: "string" },
              tables: { type: "array", items: { type: "string" } },
              permissions: { type: "array", items: { type: "string" } },
            },
          },
        },
        permissionFilters: {
          description:
            "One-argument helpers a shared function may call with a literal key. Each reads the tenant from the token.",
          type: "array",
          items: {
            type: "object",
            required: ["name", "keyPosition"],
            additionalProperties: false,
            properties: {
              name: { type: "string" },
              keyPosition: { type: "integer", minimum: 0 },
            },
          },
        },
        tenantPureHelpers: {
          description:
            "Generated helpers whose answer for one tenant and key depends only on the caller's grants of that key in the tenant.",
          type: "array",
          items: {
            type: "object",
            required: ["name", "keyArgument", "keyPosition", "tenantArgument"],
            additionalProperties: false,
            properties: {
              name: { type: "string" },
              keyArgument: { type: "string" },
              keyPosition: { type: "integer", minimum: 0 },
              tenantArgument: { type: "string" },
            },
          },
        },
        apiKeys: {
          type: "object",
          required: ["claim", "scopes", "tenant", "roles", "serviceRoles"],
          additionalProperties: false,
          properties: {
            claim: { type: "string" },
            scopes: { type: "string" },
            tenant: { type: "string" },
            roles: { type: "string" },
            serviceRoles: { type: "array", items: { type: "string" } },
          },
        },
      },
    },
    decidingColumns: {
      type: "array",
      items: {
        type: "string",
        pattern:
          "^[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*$",
      },
    },
    markers: {
      type: "object",
      required: ["hook", "grants"],
      properties: { hook: { const: "v1" }, grants: { const: "v1" } },
    },
    names: {
      description:
        "The SQL names the generated RLS exposes to application SQL, unqualified, in `schema`: per scope and per resource, as `resolveNames` gives them.",
      type: "object",
      required: ["schema", "gucPrefix", "claims", "scopes", "resources"],
      properties: {
        schema: { type: "string" },
        gucPrefix: { type: "string" },
        claims: {
          type: "object",
          required: ["tenant", "role"],
          properties: { tenant: { type: "string" }, role: { type: "string" } },
        },
        teamScope: { type: "string" },
        support: {
          type: "object",
          required: ["tenant", "kind", "allows"],
          additionalProperties: false,
          properties: {
            tenant: { type: "string" },
            kind: { type: "string" },
            allows: { type: "string" },
          },
        },
        scopes: {
          type: "object",
          additionalProperties: {
            type: "object",
            additionalProperties: { type: "string" },
          },
        },
        resources: {
          type: "object",
          additionalProperties: {
            type: "object",
            properties: {
              idType: {
                description:
                  "The id type the rls.rowHelpers pair rows and row take and return, with rows. Required when rows is set. A manifest without it is refused: run permdock generate.",
                type: "string",
              },
            },
            additionalProperties: { type: "string" },
          },
        },
      },
    },
    requires: {
      description:
        "The supabase/sdk capability-matrix feature ids the hook, the helpers and subjectFromSupabase depend on, as of the matrix release tag.",
      type: "object",
      required: ["matrix", "capabilities"],
      additionalProperties: false,
      properties: {
        matrix: {
          type: "string",
          pattern: "^capability-matrix-v1\\.[0-9]+\\.[0-9]+$",
        },
        capabilities: {
          type: "array",
          uniqueItems: true,
          items: {
            type: "string",
            pattern: "^[a-z][a-z0-9_]*\\.[a-z0-9_]+\\.[a-z0-9_]+$",
          },
        },
      },
    },
    fixtureRoles: {
      description:
        "The role keys the defineSeeds fixtures give a member, sorted; without fixture memberships, every role at the root scope and every global role. The better-supabase provider writes one fixtureRoles entry for each.",
      type: "array",
      uniqueItems: true,
      items: { type: "string" },
    },
  },
  $defs: {
    membership: {
      type: "object",
      required: ["table", "user", "scope", "id", "role", "columns"],
      properties: {
        table: {
          type: "string",
          pattern: "^[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*$",
        },
        user: { $ref: "#/$defs/user" },
        scope: { $ref: "#/$defs/value" },
        id: { $ref: "#/$defs/column" },
        role: {
          oneOf: [
            { $ref: "#/$defs/role" },
            { type: "array", minItems: 2, items: { $ref: "#/$defs/role" } },
          ],
        },
        within: {
          oneOf: [
            { $ref: "#/$defs/column" },
            {
              type: "object",
              required: ["columns"],
              additionalProperties: false,
              properties: {
                columns: {
                  type: "object",
                  additionalProperties: { $ref: "#/$defs/identifier" },
                },
              },
            },
          ],
        },
        via: { $ref: "#/$defs/value" },
        expiresAt: { $ref: "#/$defs/column" },
        disabledAt: { $ref: "#/$defs/column" },
        columns: { type: "array", items: { $ref: "#/$defs/identifier" } },
      },
    },
    identifier: { type: "string", pattern: "^[A-Za-z_][A-Za-z0-9_]*$" },
    activeRow: {
      type: "object",
      required: ["table", "id"],
      additionalProperties: false,
      properties: {
        table: { type: "string" },
        id: { $ref: "#/$defs/identifier" },
        disabledAt: { $ref: "#/$defs/identifier" },
        status: { $ref: "#/$defs/identifier" },
        active: { type: "array", items: { type: "string" } },
        keep: {
          description:
            "A scope only: the permission keys members of a suspended instance still hold.",
          type: "array",
          items: { type: "string" },
        },
      },
    },
    helperName: {
      type: "string",
      pattern:
        "^(permdock_has(_for)?|permitted_[a-z][a-z0-9_]*_(ids|permission_keys)(_for)?|permitted_[a-z][a-z0-9_]*_users|member_[a-z][a-z0-9_]*_ids(_for|_of)?|managed_[a-z][a-z0-9_]*_(ids(_for)?|rows)|permdock_support_(live|tenant|kind|allows)|permdock_can_assign(_any|_custom_role)?(_for)?|permdock_api_key_allows|permdock_token_scope_allows|permdock_interactive_allows|permdock_actor_may_write|permdock_is_contact|permdock_is_approver|permdock_manages|permdock_user_id|permdock_subject|permdock_approver_for_ids|permdock_approver_request_ids|permdock_managed_user_ids|permdock_request_approver_ids|permdock_bootstrap_permissions|permdock_role_in|tenants_with_plan|reachable_[a-z][a-z0-9_]*_ids_by_permission)$",
    },
    column: {
      type: "object",
      required: ["column"],
      additionalProperties: false,
      properties: { column: { $ref: "#/$defs/identifier" } },
    },
    role: {
      oneOf: [
        { $ref: "#/$defs/value" },
        { $ref: "#/$defs/through" },
        { $ref: "#/$defs/mapped" },
      ],
    },
    mapped: {
      type: "object",
      required: ["column", "map"],
      additionalProperties: false,
      properties: {
        column: { $ref: "#/$defs/identifier" },
        map: {
          type: "object",
          additionalProperties: { type: ["string", "null"] },
        },
      },
    },
    user: { oneOf: [{ $ref: "#/$defs/column" }, { $ref: "#/$defs/through" }] },
    through: {
      type: "object",
      required: ["column", "through"],
      additionalProperties: false,
      properties: {
        column: { $ref: "#/$defs/identifier" },
        through: {
          type: "object",
          required: ["table", "id", "column"],
          additionalProperties: false,
          properties: {
            table: {
              type: "string",
              pattern: "^[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*$",
            },
            id: { $ref: "#/$defs/identifier" },
            column: { $ref: "#/$defs/identifier" },
            on: {
              description:
                "Every referencing column to the column of table it matches, when the reference spans several columns.",
              type: "object",
              additionalProperties: { $ref: "#/$defs/identifier" },
            },
          },
        },
      },
    },
    value: {
      oneOf: [
        { $ref: "#/$defs/column" },
        {
          type: "object",
          required: ["value"],
          additionalProperties: false,
          properties: {
            value: {
              oneOf: [
                { type: "string" },
                { type: "array", items: { type: "string" } },
              ],
            },
          },
        },
      ],
    },
  },
});
