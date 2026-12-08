import { tableMembershipSource } from "permdock/supabase";

const memberships = [
  tableMembershipSource({ table: "memberships", columns: { via: "via" } }),
];

/** A `database`-mode hook over one membership table that records `via`. */
export function defaultTenantConfig(hook: Readonly<Record<string, unknown>>) {
  return {
    permissions: "../../named-scopes/policy.ts",
    policy: "../../named-scopes/policy.ts",
    rls: {
      dialect: "supabase",
      authorize: "database",
      actions: { accept: "none", disable: "none", pay: "none" },
      scopeTypes: { tenant: "text" },
      membershipSources: memberships,
    },
    supabase: { hook: { memberships, budget: 1024, ...hook } },
  };
}
