import { sources, suspension } from "../reference-app/sources.ts";

/**
 * The reference app's approvals in database mode: manager approvers,
 * out-of-office covers and no store, for the per-request and set approver
 * checks.
 */
export default {
  permissions: "../reference-app/policy.ts",
  policy: "../reference-app/policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    scopeTypes: { tenant: "uuid" },
    suspension,
    approvals: {
      delegations: true,
      managers: {
        table: "public.reporting_lines",
        user: "user_id",
        manager: "manager_id",
        tenant: "organization_id",
      },
      store: false,
    },
  },
  supabase: { hook: { memberships: sources(), suspension } },
};
