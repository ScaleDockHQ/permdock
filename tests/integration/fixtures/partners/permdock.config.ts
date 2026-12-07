import { defineConfig } from "permdock/cli";
import { junctionMembershipSource } from "permdock/supabase";

export default defineConfig({
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    tables: {
      invoice: "invoices",
      billing: false,
      platform: false,
      tenant: false,
      member: false,
      user: false,
    },
    rowHelpers: ["invoice"],
    manages: {
      partner: {
        table: "organizations",
        column: "partner_id",
        columns: ["id", "name", "slug", "partner_id", "created_at"],
      },
    },
    supportSessions: { table: "support_sessions" },
    suspension: {
      scopes: {
        organization: {
          table: "organizations",
          id: "id",
          disabledAt: "disabled_at",
        },
        partner: { table: "partners", id: "id", disabledAt: "disabled_at" },
      },
    },
  },
  supabase: {
    hook: {
      memberships: [
        junctionMembershipSource({
          scope: "organization",
          table: "organization_users",
          user: "user_id",
          id: "organization_id",
          roles: "role",
        }),
        junctionMembershipSource({
          scope: "partner",
          table: "partner_members",
          user: "user_id",
          id: "partner_id",
          roles: "role",
          disabledAt: "disabled_at",
        }),
      ],
      roles: { table: "user_roles", user: "user_id", role: "role" },
    },
  },
});
