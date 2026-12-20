/**
 * The generated approval store with out-of-office covers and tenant approval
 * policies, behind better-supabase's session check.
 */
export default {
  permissions: "../custom-role-writes/permissions.ts",
  policy: "../custom-role-writes/policy.ts",
  rls: {
    actions: { assignRole: "none" },
    dialect: "supabase",
    scopeTypes: { tenant: "text" },
    approvals: { delegations: true, tenantPolicies: { manage: "job.update" } },
    liveSessions: "better-supabase",
  },
};
