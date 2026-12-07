export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    helpersOnly: true,
    scopeTypes: { organization: "uuid" },
    authorize: "database",
    tables: { invoice: "invoices", document: false },
    memberships: {
      scopes: {
        organization: {
          table: "organization_members",
          columns: { organization: "organization_id" },
          user: "user_id",
          role: "role",
        },
      },
    },
  },
};
