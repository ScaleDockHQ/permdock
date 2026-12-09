export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "guc",
    scopeTypes: { customer: "text" },
    authorize: "database",
    tables: { booking: "bookings" },
    contacts: { via: "contact", table: "portal_users", user: "user_id" },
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
