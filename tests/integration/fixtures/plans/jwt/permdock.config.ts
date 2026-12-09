import { tableMembershipSource } from "permdock/supabase";

export default {
  permissions: "../policy.ts",
  policy: "../policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "jwt",
    plans: {
      table: "organization_plans",
      tenant: "organization_id",
      plan: "plan",
      expiresAt: "expires_at",
    },
  },
  supabase: {
    hook: {
      roles: false,
      memberships: [tableMembershipSource({ table: "memberships" })],
    },
  },
};
