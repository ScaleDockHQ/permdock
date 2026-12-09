export default {
  permissions: "./src/permissions.ts",
  policy: "./src/policy.ts",
  rls: {
    dialect: "supabase",
    scopeTypes: { customer: "text" },
    tables: { booking: "bookings" },
    contacts: { table: "portal_users", user: "user_id" },
  },
};
