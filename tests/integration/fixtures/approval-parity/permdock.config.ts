import { permissions } from "./permissions.ts";

const requester = {
  column: "staff_id",
  table: "public.staff",
  user: "user_id",
};

/**
 * One chain of staff rows, set once on `managers.chain`, that the user helpers,
 * the row helpers and every decider share. Rows without a user account pass the
 * walk on. Each decider names the permission it approves, so a cover limited to
 * that permission counts for it and for no other.
 */
export default {
  permissions: "./permissions.ts",
  policy: "./policy.ts",
  rls: {
    actions: {},
    dialect: "supabase",
    tables: { timeOff: false, expense: false, timeTracking: false },
    approvals: {
      delegations: true,
      managers: {
        chain: {
          table: "public.staff",
          reportsTo: "reports_to",
          user: "user_id",
          tenant: "organization_id",
          active: { status: "status", inactive: ["left"], endsOn: "ends_on" },
        },
      },
      deciders: {
        leave: {
          table: "public.leave_requests",
          requester,
          tenant: "organization_id",
          resource: "leave",
          permission: permissions.timeOff.approve,
        },
        expense: {
          table: "public.expense_claims",
          requester,
          tenant: "organization_id",
          resource: "expense",
          permission: permissions.expense.approve,
        },
        timesheet: {
          table: "public.timesheets",
          requester,
          tenant: "organization_id",
          resource: "time",
          permission: permissions.timeTracking.approve,
          depth: 20,
        },
        timesheet_deep: {
          table: "public.timesheets",
          requester,
          tenant: "organization_id",
          resource: "time",
          permission: permissions.timeTracking.approve,
          depth: 24,
        },
        // The same table with no permission: only a cover for every permission
        // counts.
        timesheet_unmapped: {
          table: "public.timesheets",
          requester,
          tenant: "organization_id",
          resource: "time",
        },
      },
    },
  },
};
