/**
 * PermDock-owned SQL helper definitions shared between the RLS/SQL generator
 * (`src/cli/rls`, `src/cli/sql`, `src/cli/supabase-hook`) and the
 * `better-supabase` authorization provider (`src/better-supabase`).
 *
 * Keeping one table inside PermDock prevents generated helper names, manifest
 * listings, argument signatures and caller roles from drifting while keeping
 * PermDock independent of better-supabase (decision 0099).
 */
export type SqlHelperDef = {
  /** SQL function name, with `{scope}` for per-scope helpers. */
  readonly name: string;
  /**
   * Manifest `rls.helpers` name written alongside `name` when a permission-key
   * helper ships next to a grant-key helper.
   */
  readonly listedAs?: string;
  /** Default SQL argument types when the manifest does not override them. */
  readonly args: string;
  /** Postgres role that calls the helper in generated templates. */
  readonly role: "authenticated" | "postgres" | "supabase_auth_admin";
};

export const SQL_HELPER_DEFS: {
  readonly has: SqlHelperDef;
  readonly hasFor: SqlHelperDef;
  readonly hasPermission: SqlHelperDef;
  readonly hasPermissionFor: SqlHelperDef;
  readonly permittedIds: SqlHelperDef;
  readonly permittedIdsFor: SqlHelperDef;
  readonly permittedIdsByPermission: SqlHelperDef;
  readonly permittedIdsByPermissionFor: SqlHelperDef;
  readonly permittedPermissionKeys: SqlHelperDef;
  readonly permittedPermissionKeysFor: SqlHelperDef;
  readonly permittedUsers: SqlHelperDef;
  readonly reachableIdsByPermission: SqlHelperDef;
  readonly memberIds: SqlHelperDef;
  readonly memberIdsFor: SqlHelperDef;
  readonly memberIdsOf: SqlHelperDef;
  readonly canAssign: SqlHelperDef;
  readonly canAssignFor: SqlHelperDef;
  readonly canAssignAny: SqlHelperDef;
  readonly canAssignAnyFor: SqlHelperDef;
  readonly actorMayWrite: SqlHelperDef;
  readonly subject: SqlHelperDef;
  readonly bootstrapPermissions: SqlHelperDef;
  readonly roleIn: SqlHelperDef;
  readonly isApprover: SqlHelperDef;
  readonly approverRequestIds: SqlHelperDef;
  readonly manages: SqlHelperDef;
  readonly managedUserIds: SqlHelperDef;
  readonly requestApproverIds: SqlHelperDef;
} = Object.freeze({
  has: Object.freeze({
    name: "permdock_has",
    args: "text",
    role: "authenticated",
  }),
  hasFor: Object.freeze({
    name: "permdock_has_for",
    args: "uuid, text",
    role: "postgres",
  }),
  hasPermission: Object.freeze({
    name: "permdock_has_permission",
    listedAs: "permdock_has",
    args: "text",
    role: "authenticated",
  }),
  hasPermissionFor: Object.freeze({
    name: "permdock_has_permission_for",
    listedAs: "permdock_has_for",
    args: "uuid, text",
    role: "postgres",
  }),
  permittedIds: Object.freeze({
    name: "permitted_{scope}_ids",
    args: "text",
    role: "authenticated",
  }),
  permittedIdsFor: Object.freeze({
    name: "permitted_{scope}_ids_for",
    args: "uuid, text",
    role: "postgres",
  }),
  permittedIdsByPermission: Object.freeze({
    name: "permitted_{scope}_ids_by_permission",
    listedAs: "permitted_{scope}_ids",
    args: "text",
    role: "authenticated",
  }),
  permittedIdsByPermissionFor: Object.freeze({
    name: "permitted_{scope}_ids_by_permission_for",
    listedAs: "permitted_{scope}_ids_for",
    args: "uuid, text",
    role: "postgres",
  }),
  permittedPermissionKeys: Object.freeze({
    name: "permitted_{scope}_permission_keys",
    args: "uuid",
    role: "authenticated",
  }),
  permittedPermissionKeysFor: Object.freeze({
    name: "permitted_{scope}_permission_keys_for",
    args: "uuid, uuid",
    role: "postgres",
  }),
  permittedUsers: Object.freeze({
    name: "permitted_{scope}_users",
    args: "text, uuid",
    role: "postgres",
  }),
  reachableIdsByPermission: Object.freeze({
    name: "reachable_{scope}_ids_by_permission",
    args: "text",
    role: "authenticated",
  }),
  memberIds: Object.freeze({
    name: "member_{scope}_ids",
    args: "",
    role: "authenticated",
  }),
  memberIdsFor: Object.freeze({
    name: "member_{scope}_ids_for",
    args: "uuid",
    role: "supabase_auth_admin",
  }),
  memberIdsOf: Object.freeze({
    name: "member_{scope}_ids_of",
    args: "uuid",
    role: "authenticated",
  }),
  canAssign: Object.freeze({
    name: "permdock_can_assign",
    args: "text, text",
    role: "authenticated",
  }),
  canAssignFor: Object.freeze({
    name: "permdock_can_assign_for",
    args: "uuid, text, text",
    role: "postgres",
  }),
  canAssignAny: Object.freeze({
    name: "permdock_can_assign_any",
    args: "text, uuid, text, text",
    role: "authenticated",
  }),
  canAssignAnyFor: Object.freeze({
    name: "permdock_can_assign_any_for",
    args: "uuid, text, uuid, text, text",
    role: "postgres",
  }),
  actorMayWrite: Object.freeze({
    name: "permdock_actor_may_write",
    args: "",
    role: "authenticated",
  }),
  subject: Object.freeze({
    name: "permdock_subject",
    args: "",
    role: "authenticated",
  }),
  bootstrapPermissions: Object.freeze({
    name: "permdock_bootstrap_permissions",
    args: "text",
    role: "authenticated",
  }),
  roleIn: Object.freeze({
    name: "permdock_role_in",
    args: "text, uuid",
    role: "postgres",
  }),
  isApprover: Object.freeze({
    name: "permdock_is_approver",
    args: "jsonb, text",
    role: "postgres",
  }),
  approverRequestIds: Object.freeze({
    name: "permdock_approver_request_ids",
    args: "jsonb, jsonb, boolean",
    role: "postgres",
  }),
  manages: Object.freeze({
    name: "permdock_manages",
    args: "uuid, integer",
    role: "postgres",
  }),
  managedUserIds: Object.freeze({
    name: "permdock_managed_user_ids",
    args: "uuid",
    role: "authenticated",
  }),
  requestApproverIds: Object.freeze({
    name: "permdock_request_approver_ids",
    args: "uuid, uuid",
    role: "authenticated",
  }),
});

/** Expands a `{scope}` placeholder inside a helper definition name. */
export function scopeHelperName(def: SqlHelperDef, scope: string): string {
  return def.name.replaceAll("{scope}", scope);
}
