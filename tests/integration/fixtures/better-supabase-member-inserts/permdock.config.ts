/**
 * Members seated by a client insert into the app's memberships table, which
 * better-supabase's memberships block maps and its organizations block guards
 * with `assignmentGuard: "external"`: PermDock's assignment trigger decides the
 * role.
 */
export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    actions: { assignRole: "none" },
    tables: { job: false, member: false },
    assignments: {},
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
