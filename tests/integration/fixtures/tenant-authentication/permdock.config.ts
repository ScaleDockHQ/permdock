export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    scopeTypes: { tenant: "text" },
    authorize: "database",
    tenants: "all",
    memberships: {
      scopes: {
        org: {
          table: "org_members",
          user: "user_id",
          role: "role",
          columns: { org: "org_id" },
        },
      },
    },
    tenantAuthentication: {
      table: "org_authentication",
      columns: {
        tenant: "org_id",
        aal: "aal",
        amr: "amr",
        maxAge: "max_age",
        sso: "sso_issuers",
      },
    },
  },
};
