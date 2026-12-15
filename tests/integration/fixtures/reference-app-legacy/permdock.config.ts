import { sources, suspension } from "../reference-app/sources.ts";

/**
 * The reference app before adoption: hand-written policies over its own
 * helpers, PermDock writing only the helpers.
 */
export default {
  permissions: "../reference-app/policy.ts",
  policy: "../reference-app/policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    scopeTypes: { tenant: "uuid" },
    suspension,
    helpersOnly: true,
    // The hand-written policies predate the actor guard; these tests read the helper calls.
    readOnlyActors: false,
    roleValues: { org_member: "member" },
    migrate: {
      helpers: {
        org_ids_with_permission: { form: "ids", scope: "organization" },
        has_org_permission: { form: "row", scope: "organization" },
        authorize_scope: { form: "scoped" },
        is_system_user_with: { form: "global" },
        is_org_member: { form: "membership", scope: "organization" },
        has_org_role: { form: "role", scope: "organization" },
      },
      keys: {
        "organization.customers.view": "customers.read",
        "system.organizations.view": "organizations.read",
      },
      prefixes: { "organization.": "" },
      globalScopes: ["system"],
    },
  },
  supabase: { hook: { memberships: sources(), suspension } },
};
