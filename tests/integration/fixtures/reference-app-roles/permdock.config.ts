import { roleKey, sources, suspension } from "./sources.ts";

/**
 * The reference app's role tables: `user_roles (user_id, role_id)` and
 * `organization_users (user_id, organization_id, role_id)` both reference
 * `roles (id, scope, key, organization_id)`, and role keys live on `roles.key`.
 * Portal contacts in `customer_contacts` reach their login through
 * `contact_profiles.user_id`.
 */
export default {
  permissions: "../reference-app/policy.ts",
  policy: "../reference-app/policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    scopeTypes: { tenant: "uuid" },
    suspension,
    roles: { table: "user_roles", role: roleKey },
  },
  supabase: { hook: { memberships: sources(), suspension } },
};
