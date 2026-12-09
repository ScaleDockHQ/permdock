export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "guc",
    scopeTypes: { tenant: "text" },
    authorize: "database",
    contacts: { via: "contact" },
    actions: { accept: "update" },
    memberships: {
      scopes: {
        customer: {
          table: "customer_members",
          user: "user_id",
          role: "role",
          via: "via",
          columns: { customer: "customer_id" },
        },
      },
    },
  },
};
