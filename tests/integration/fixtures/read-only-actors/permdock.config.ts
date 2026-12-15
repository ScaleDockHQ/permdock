/**
 * `rls.readOnlyActors` is left out: agents, support and impersonation sessions
 * are read-only in the database by default.
 */
export default {
  permissions: "../assignments/policy.ts",
  policy: "../assignments/policy.ts",
  rls: {
    dialect: "supabase",
    scopeTypes: { tenant: "text" },
    authorize: "database",
    actions: { assignRole: "none" },
    memberships: {
      scopes: {
        tenant: {
          table: "organization_members",
          columns: { tenant: "organization_id" },
          user: "user_id",
          role: "role",
        },
      },
    },
  },
};
