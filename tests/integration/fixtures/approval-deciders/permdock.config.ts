/**
 * Manager deciders over an edge view, shaped like CentraKit: requests point at
 * an employees row that holds the user.
 */
export default {
  permissions: "../custom-role-writes/permissions.ts",
  policy: "../custom-role-writes/policy.ts",
  rls: {
    actions: { assignRole: "none" },
    dialect: "supabase",
    approvals: {
      delegations: true,
      managers: {
        table: "public.approval_reporting_lines",
        user: "user_id",
        manager: "manager_id",
        tenant: "organization_id",
        rows: {
          table: "public.employees",
          user: "user_id",
          tenant: "organization_id",
        },
      },
      deciders: {
        time_off: {
          table: "public.time_off_requests",
          requester: {
            column: "employee_id",
            table: "public.employees",
            user: "user_id",
          },
          tenant: "organization_id",
          resource: "leave",
        },
        expense_claim: {
          table: "public.expenses",
          requester: {
            column: "employee_id",
            table: "public.employees",
            user: "user_id",
          },
          tenant: "organization_id",
          resource: "expense",
          match: { kind: "claim" },
        },
        timesheet: {
          table: "public.timesheets",
          requester: {
            column: "employee_id",
            table: "public.employees",
            user: "user_id",
          },
          tenant: "organization_id",
          resource: "time-entry",
        },
      },
    },
  },
};
