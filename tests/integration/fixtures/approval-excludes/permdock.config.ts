export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "guc",
    scopeTypes: { tenant: "text" },
    authorize: "database",
    approvals: true,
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
  },
};
