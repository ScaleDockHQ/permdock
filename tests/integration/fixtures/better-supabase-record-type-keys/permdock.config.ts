/**
 * A calendar whose events take their write key from the catalog's `answers`:
 * better-supabase 0.104.0 applies the provider's `actionKeys.recordTypes` to
 * the record types a block registers.
 */
export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    actions: { assignRole: "none" },
    tables: { calendar: false, events: false, agenda: false },
    memberships: {
      scopes: {
        tenant: {
          table: "organization_memberships",
          columns: { tenant: "organization_id" },
          user: "user_id",
          role: "role",
        },
      },
    },
  },
};
