import { SQL_HELPER_DEFS } from "../../supabase/sql-helpers.ts";

/**
 * Objects the ownership rules add next to the helpers. Names are part of the
 * SQL contract.
 */
export const OWNERSHIP: {
  readonly canAssign: string;
  readonly canAssignFor: string;
  readonly canAssignAny: string;
  readonly canAssignAnyFor: string;
  readonly holders: "permdock_holders";
  readonly transferOnly: "permdock_transfer_only";
  readonly exclusive: "permdock_exclusive";
} = {
  canAssign: SQL_HELPER_DEFS.canAssign.name,
  canAssignFor: SQL_HELPER_DEFS.canAssignFor.name,
  canAssignAny: SQL_HELPER_DEFS.canAssignAny.name,
  canAssignAnyFor: SQL_HELPER_DEFS.canAssignAnyFor.name,
  holders: "permdock_holders",
  transferOnly: "permdock_transfer_only",
  exclusive: "permdock_exclusive",
};

/** Objects `rls.assignments` adds. Names are part of the SQL contract. */
export const ASSIGNMENTS = {
  custom: "permdock_can_assign_custom_role",
  customFor: "permdock_can_assign_custom_role_for",
  trigger: "permdock_assignment",
} as const;
