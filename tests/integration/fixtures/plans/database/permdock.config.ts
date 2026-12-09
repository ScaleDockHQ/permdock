import { tableMembershipSource } from "permdock/supabase";

export default {
  permissions: "../policy.ts",
  policy: "../policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    membershipSources: [tableMembershipSource({ table: "memberships" })],
    plans: {
      table: "organization_plans",
      tenant: "organization_id",
      plan: "plan",
      expiresAt: "expires_at",
    },
  },
  supabase: {
    hook: { memberships: [tableMembershipSource({ table: "memberships" })] },
  },
};
