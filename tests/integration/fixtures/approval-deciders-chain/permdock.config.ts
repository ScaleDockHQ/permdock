const staff = {
  table: "public.staff",
  reportsTo: "reports_to",
  user: "user_id",
  tenant: "organization_id",
  active: { status: "status", inactive: ["left"], endsOn: "ends_on" },
};

const requester = {
  column: "staff_id",
  table: "public.staff",
  user: "user_id",
};

/**
 * Manager deciders that walk a self-referencing staff table via
 * `rls.approvals.managers.chain`, where a requester or a manager in the middle
 * of the chain may have no user account.
 */
export default {
  permissions: "../custom-role-writes/permissions.ts",
  policy: "../custom-role-writes/policy.ts",
  rls: {
    actions: { assignRole: "none" },
    dialect: "supabase",
    approvals: {
      delegations: true,
      managers: { chain: staff },
      deciders: {
        absence: {
          table: "public.absence_requests",
          requester,
          tenant: "organization_id",
          resource: "leave",
        },
        absence_typed: {
          table: "public.absence_requests",
          requester,
          tenant: "organization_id",
          resource: "absence_request",
        },
        hours: {
          table: "public.hour_sheets",
          requester,
          tenant: "organization_id",
          resource: "time",
          depth: 20,
        },
      },
    },
  },
};
