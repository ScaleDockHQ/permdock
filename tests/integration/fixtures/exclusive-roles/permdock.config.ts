export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "guc",
    scopeTypes: { tenant: "text" },
    authorize: "database",
    memberships: {
      scopes: {
        branch: {
          table: "branch_members",
          user: "user_id",
          role: "role",
          columns: { branch: "branch_id" },
        },
      },
    },
  },
};
