import { describe, expect, it } from "vitest";

import {
  APPROVER_REQUEST_IDS as BSB_APPROVER_REQUEST_IDS,
  IS_APPROVER as BSB_IS_APPROVER,
  MANAGES as BSB_MANAGES,
} from "../../src/better-supabase/approvers.ts";
import { ASSIGN_ANY } from "../../src/better-supabase/provider-functions.ts";
import { REQUEST_APPROVER_IDS } from "../../src/cli/rls/approval-chain.ts";
import { MANAGES } from "../../src/cli/rls/approval-managers.ts";
import { APPROVER_REQUEST_IDS } from "../../src/cli/rls/approval-request-ids.ts";
import { MANAGED_USER_IDS } from "../../src/cli/rls/approval-sets.ts";
import { IS_APPROVER } from "../../src/cli/rls/approvals.ts";
import { OWNERSHIP } from "../../src/cli/rls/ownership-names.ts";
import { permittedUsersHelper } from "../../src/cli/rls/permission-holders.ts";
import {
  PERMISSION_HELPERS,
  permissionKeysForHelper,
  permissionKeysHelper,
  permittedByPermissionHelper,
} from "../../src/cli/rls/permission-keys.ts";
import { ACTOR_MAY_WRITE } from "../../src/cli/rls/policies.ts";
import { reachableByPermissionHelper } from "../../src/cli/rls/reachable.ts";
import {
  BOOTSTRAP_PERMISSIONS,
  memberForHelper,
  memberIdsHelper,
  memberOfHelper,
  permittedForHelper,
  permittedIdsHelper,
} from "../../src/cli/sql/names.ts";
import { CUSTOM_ROLES, HELPERS } from "../../src/cli/sql/shared.ts";
import { PERMDOCK_SUBJECT } from "../../src/cli/supabase-hook/api.ts";
import {
  SQL_HELPER_DEFS,
  scopeHelperName,
} from "../../src/supabase/sql-helpers.ts";

describe("unified SQL helper definitions", () => {
  it("keeps RLS CLI helpers and better-supabase provider constants aligned on one table", () => {
    expect(HELPERS.has).toBe(SQL_HELPER_DEFS.has.name);
    expect(HELPERS.hasFor).toBe(SQL_HELPER_DEFS.hasFor.name);
    expect(PERMISSION_HELPERS.has).toBe(SQL_HELPER_DEFS.hasPermission.name);
    expect(PERMISSION_HELPERS.hasFor).toBe(
      SQL_HELPER_DEFS.hasPermissionFor.name,
    );
    expect(OWNERSHIP.canAssign).toBe(SQL_HELPER_DEFS.canAssign.name);
    expect(OWNERSHIP.canAssignFor).toBe(SQL_HELPER_DEFS.canAssignFor.name);
    expect(OWNERSHIP.canAssignAny).toBe(SQL_HELPER_DEFS.canAssignAny.name);
    expect(OWNERSHIP.canAssignAnyFor).toBe(
      SQL_HELPER_DEFS.canAssignAnyFor.name,
    );
    expect(ASSIGN_ANY.canAssign.helper).toBe(SQL_HELPER_DEFS.canAssignAny.name);
    expect(ASSIGN_ANY.canAssignFor.helper).toBe(
      SQL_HELPER_DEFS.canAssignAnyFor.name,
    );
    expect(ACTOR_MAY_WRITE).toBe(SQL_HELPER_DEFS.actorMayWrite.name);
    expect(PERMDOCK_SUBJECT).toBe(SQL_HELPER_DEFS.subject.name);
    expect(BOOTSTRAP_PERMISSIONS).toBe(
      SQL_HELPER_DEFS.bootstrapPermissions.name,
    );
    expect(CUSTOM_ROLES.roleIn).toBe(SQL_HELPER_DEFS.roleIn.name);
    expect(IS_APPROVER).toBe(SQL_HELPER_DEFS.isApprover.name);
    expect(BSB_IS_APPROVER).toBe(SQL_HELPER_DEFS.isApprover.name);
    expect(APPROVER_REQUEST_IDS).toBe(SQL_HELPER_DEFS.approverRequestIds.name);
    expect(BSB_APPROVER_REQUEST_IDS).toBe(
      SQL_HELPER_DEFS.approverRequestIds.name,
    );
    expect(MANAGES).toBe(SQL_HELPER_DEFS.manages.name);
    expect(BSB_MANAGES).toBe(SQL_HELPER_DEFS.manages.name);
    expect(MANAGED_USER_IDS).toBe(SQL_HELPER_DEFS.managedUserIds.name);
    expect(REQUEST_APPROVER_IDS).toBe(SQL_HELPER_DEFS.requestApproverIds.name);
  });

  it("expands every scoped helper identically across CLI builders and SQL_HELPER_DEFS", () => {
    const scope = "organization";
    expect(permittedIdsHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.permittedIds, scope),
    );
    expect(permittedForHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.permittedIdsFor, scope),
    );
    expect(permittedByPermissionHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.permittedIdsByPermission, scope),
    );
    expect(permissionKeysHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.permittedPermissionKeys, scope),
    );
    expect(permissionKeysForHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.permittedPermissionKeysFor, scope),
    );
    expect(permittedUsersHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.permittedUsers, scope),
    );
    expect(reachableByPermissionHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.reachableIdsByPermission, scope),
    );
    expect(memberIdsHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.memberIds, scope),
    );
    expect(memberForHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.memberIdsFor, scope),
    );
    expect(memberOfHelper(scope)).toBe(
      scopeHelperName(SQL_HELPER_DEFS.memberIdsOf, scope),
    );
  });
});
