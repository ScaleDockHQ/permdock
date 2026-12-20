import type { Policy } from "../../core/policy-types.ts";
import type {
  SupabaseDatabaseManifest,
  SupabaseHookManifest,
  SupabaseManifestActiveRow,
  SupabaseManifestHelper,
  SupabaseManifestRequires,
  SupabaseManifestRls,
} from "../../supabase/manifest.ts";
import type { RlsSqlContext } from "../sql/context.ts";
import type {
  PermDockConfig,
  RlsActiveRow,
  RlsCustomRoleTable,
  RlsSuspendedScope,
} from "../types.ts";
import type { Parts } from "./parts.ts";

import { hasConditionOp } from "../../conditions/ast.ts";
import { isRecord } from "../../core/compact.ts";
import { rootScope } from "../../core/scopes.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { keptKeys } from "../../supabase/keep.ts";
import { SUPABASE_MANIFEST_SCHEMA } from "../core/version.ts";
import { API_KEY_ALLOWS, apiKeyFields } from "../rls/api-keys.ts";
import { REQUEST_APPROVER_IDS } from "../rls/approval-chain.ts";
import { MANAGES, managersTenant } from "../rls/approval-managers.ts";
import { APPROVER_REQUEST_IDS } from "../rls/approval-request-ids.ts";
import { APPROVER_FOR_IDS, MANAGED_USER_IDS } from "../rls/approval-sets.ts";
import { IS_APPROVER } from "../rls/approvals.ts";
import { guardedTables } from "../rls/assignments.ts";
import { CONTACT_WRITES } from "../rls/contact-writes.ts";
import {
  INTERACTIVE_ALLOWS,
  interactiveOnlyKeys,
} from "../rls/interactive-only.ts";
import { ASSIGNMENTS, OWNERSHIP } from "../rls/ownership-names.ts";
import { ownershipRules } from "../rls/ownership.ts";
import { permittedUsersHelper } from "../rls/permission-holders.ts";
import { permissionKeysForHelper } from "../rls/permission-keys.ts";
import { ACTOR_MAY_WRITE, readOnlyActorKinds } from "../rls/policies.ts";
import { resolveAuthorize } from "../rls/rbac.ts";
import { reachableByPermissionHelper } from "../rls/reachable.ts";
import {
  permissionFiltersOf,
  tenantPureHelpersOf,
} from "../rls/shared-functions.ts";
import { SUPPORT_HELPERS } from "../rls/support-tenant.ts";
import { TOKEN_SCOPE_ALLOWS, tokenScopesOn } from "../rls/token-scopes.ts";
import { checkSuspension } from "../sql/active.ts";
import { firstScopeType, scopeTypeOf, tenantTypeOf } from "../sql/columns.ts";
import { decidingColumns } from "../sql/deciding-columns.ts";
import { HOOK_MARKER } from "../sql/markers.ts";
import {
  BOOTSTRAP_PERMISSIONS,
  isTeamScope,
  managedIdsForHelper,
  managedIdsHelper,
  managedRowsHelper,
  memberForHelper,
  memberIdsHelper,
  memberOfHelper,
  permittedForHelper,
  permittedIdsHelper,
} from "../sql/names.ts";
import { resolveNames } from "../sql/resolve-names.ts";
import { CUSTOM_ROLES, customRolesOn, HELPERS, PLANS } from "../sql/shared.ts";
import { USER_ID_HELPER } from "../sql/subject.ts";
import { hookActiveTenant } from "./active-tenant.ts";
import { PERMDOCK_SUBJECT } from "./api.ts";
import { hookClaims } from "./claims.ts";
import { BUDGET_MEASURE } from "./sql.ts";
import { HOOK_TEAM_READER, hookTeamsHelper } from "./teams.ts";
import { AUTHZ_VERSION_BUMP } from "./version.ts";

function helperList(
  parts: Parts,
  types: ReadonlyMap<string, string>,
): readonly SupabaseManifestHelper[] {
  const client = ["authenticated"];
  const teams = hookTeamsHelper(parts);
  // A `{scope}` template names `member_<scope>_ids_for` for every scope once
  // any scope has the function.
  const memberFor =
    parts.helpers.memberFor.length === 0
      ? new Set<string>()
      : new Set(parts.scopes.map((scope) => scope.name));
  return [
    helperEntry(HELPERS.has, "p_grant text", "boolean", client),
    ...parts.scopes.flatMap((scope): SupabaseManifestHelper[] => {
      const returns = `setof ${types.get(scope.name) ?? "uuid"}`;
      return [
        helperEntry(
          permittedIdsHelper(scope.name),
          "p_grant text",
          returns,
          client,
        ),
        helperEntry(memberIdsHelper(scope.name), "", returns, client),
        ...(memberFor.has(scope.name)
          ? [
              helperEntry(
                memberForHelper(scope.name),
                isTeamScope(scope.name)
                  ? "p_user uuid, p_active text"
                  : "p_user uuid",
                returns,
                ["supabase_auth_admin"],
              ),
            ]
          : []),
        ...(parts.helpers.memberFor.includes(scope.name) &&
        isTeamScope(scope.name)
          ? [
              helperEntry(
                memberOfHelper(scope.name),
                "p_user uuid",
                returns,
                client,
              ),
            ]
          : []),
      ];
    }),
    ...(teams === undefined
      ? []
      : [
          helperEntry(
            HOOK_TEAM_READER,
            "p_user uuid, p_active text",
            "setof uuid",
            parts.hook.security === "definer" ? [] : ["supabase_auth_admin"],
          ),
          helperEntry(teams, "p_user uuid", "setof uuid", client),
        ]),
  ];
}

function helperEntry(
  name: string,
  args: string,
  returns: string,
  execute: readonly string[],
): SupabaseManifestHelper {
  return { name, args, returns, execute };
}

/**
 * The helpers the RLS generator writes beyond the ones the hook's claims feed:
 * the `_for` forms in `database` mode, `permdock_role_in` with custom roles
 * there, and the assignment checks when a role declares `assigns` (known only
 * with the policy).
 */
function trustedHelpers(
  parts: Parts,
  config: PermDockConfig,
  types: ReadonlyMap<string, string>,
  tenantType: string,
  policy: Policy | undefined,
): readonly SupabaseManifestHelper[] {
  const database = resolveAuthorize(config) === "database";
  const custom = database && customRolesOn(config.rls);
  const everyFor = parts.scopes.every((scope) =>
    parts.helpers.memberFor.includes(scope.name),
  );
  const client = ["authenticated"];
  const root = rootScope(parts.scopes);
  const scopeTypes = parts.scopes.map(
    (scope) => [scope.name, types.get(scope.name) ?? "uuid"] as const,
  );
  const forUser = database
    ? [
        helperEntry(HELPERS.hasFor, "p_user uuid, p_grant text", "boolean", []),
        ...scopeTypes.map(([scope, type]) =>
          helperEntry(
            permittedForHelper(scope),
            "p_user uuid, p_grant text",
            `setof ${type}`,
            [],
          ),
        ),
        ...scopeTypes.map(([scope, type]) =>
          helperEntry(
            permissionKeysForHelper(scope),
            `p_user uuid, p_id ${type}`,
            "setof text",
            [],
          ),
        ),
        ...scopeTypes
          .filter(([scope]) => parts.helpers.holders.includes(scope))
          .map(([scope, type]) =>
            helperEntry(
              permittedUsersHelper(scope),
              `p_permission text, p_id ${type}`,
              "setof uuid",
              [],
            ),
          ),
      ]
    : [];
  const keyed = [
    helperEntry(USER_ID_HELPER, "", "uuid", client),
    helperEntry(PERMDOCK_SUBJECT, "", "jsonb", client),
    helperEntry(PERMDOCK_SUBJECT, "p_tenant text", "jsonb", client),
    helperEntry(BOOTSTRAP_PERMISSIONS, "p_tenant text", "jsonb", client),
    ...(root === undefined
      ? []
      : [
          helperEntry(
            reachableByPermissionHelper(root),
            "p_permission text",
            `setof ${tenantType}`,
            client,
          ),
          ...(Object.keys(config.rls?.manages ?? {}).length === 0
            ? []
            : [
                helperEntry(
                  managedIdsHelper(root),
                  "p_grant text",
                  `setof ${tenantType}`,
                  client,
                ),
                ...(database
                  ? [
                      helperEntry(
                        managedIdsForHelper(root),
                        "p_user uuid, p_grant text",
                        `setof ${tenantType}`,
                        [],
                      ),
                    ]
                  : []),
                ...(Object.values(config.rls?.manages ?? {}).some(
                  (entry) => (entry.columns?.length ?? 0) > 0,
                )
                  ? [
                      helperEntry(
                        managedRowsHelper(root),
                        "p_grant text",
                        "setof jsonb",
                        client,
                      ),
                    ]
                  : []),
              ]),
        ]),
    ...(config.rls?.supportSessions !== undefined ||
    Object.keys(config.rls?.manages ?? {}).length > 0 ||
    parts.scopes.some(
      (scope) => scope.manages !== undefined || scope.support !== undefined,
    )
      ? [
          ...(typeof config.rls?.supportSessions === "object"
            ? [helperEntry(SUPPORT_HELPERS.live, "", "boolean", client)]
            : []),
          helperEntry(SUPPORT_HELPERS.tenant, "", "text", client),
          helperEntry(SUPPORT_HELPERS.kind, "", "text", client),
          helperEntry(
            SUPPORT_HELPERS.allows,
            "p_grant text",
            "boolean",
            client,
          ),
        ]
      : []),
    ...(config.rls?.apiKeys === undefined
      ? []
      : [helperEntry(API_KEY_ALLOWS, "p_grant text", "boolean", client)]),
    ...(tokenScopesOn(config.rls?.tokenScopes)
      ? [helperEntry(TOKEN_SCOPE_ALLOWS, "p_grant text", "boolean", client)]
      : []),
    ...(policy === undefined || interactiveOnlyKeys(policy) === undefined
      ? []
      : [helperEntry(INTERACTIVE_ALLOWS, "p_grant text", "boolean", client)]),
    ...(readOnlyActorKinds(config.rls?.readOnlyActors) === undefined
      ? []
      : [helperEntry(ACTOR_MAY_WRITE, "", "boolean", client)]),
    ...(config.rls?.contacts?.table === undefined
      ? []
      : [helperEntry(CONTACT_WRITES.helper, "", "boolean", client)]),
    ...(config.rls?.approvals === true ||
    typeof config.rls?.approvals === "object"
      ? [
          helperEntry(
            IS_APPROVER,
            typeof config.rls.approvals === "object" &&
              (config.rls.approvals.delegations === true ||
                config.rls.approvals.managers !== undefined)
              ? "p_approvers jsonb, p_tenant text, p_requester text, p_resource text"
              : "p_approvers jsonb, p_tenant text",
            "boolean",
            client,
          ),
          helperEntry(APPROVER_FOR_IDS, "", "setof uuid", client),
          helperEntry(
            APPROVER_REQUEST_IDS,
            "p_requests jsonb, p_kinds jsonb, p_current boolean",
            "setof text",
            client,
          ),
        ]
      : []),
    ...(typeof config.rls?.approvals === "object" &&
    config.rls.approvals.managers !== undefined
      ? [
          helperEntry(
            MANAGES,
            "p_requester text, p_levels integer",
            "boolean",
            [],
          ),
          helperEntry(
            MANAGED_USER_IDS,
            managersTenant(config.rls.approvals.managers) === undefined
              ? ""
              : `p_tenant ${tenantType}`,
            "setof uuid",
            client,
          ),
          helperEntry(
            REQUEST_APPROVER_IDS,
            `${
              managersTenant(config.rls.approvals.managers) === undefined
                ? "p_requester uuid"
                : `p_requester uuid, p_tenant ${tenantType}`
            }${config.rls.approvals.delegations === true ? ", p_resource text" : ""}`,
            "setof uuid",
            client,
          ),
        ]
      : []),
    ...forUser,
    ...(custom
      ? [
          helperEntry(
            CUSTOM_ROLES.roleIn,
            `p_role text, p_tenant ${tenantType}`,
            "boolean",
            [],
          ),
        ]
      : []),
  ];
  const assigns =
    policy !== undefined &&
    (ownershipRules(policy, parts.scopes)?.assigns.length ?? 0) > 0;
  if (!assigns) {
    return keyed;
  }
  const customArgs = `p_tenant ${tenantType}, p_scope text, p_scope_id text, p_role text`;
  const anyArgs = `p_role text, p_tenant ${tenantType}, p_scope text, p_scope_id text`;
  return [
    ...keyed,
    helperEntry(
      OWNERSHIP.canAssign,
      "p_role text, p_scope_id text",
      "boolean",
      client,
    ),
    ...(database
      ? [
          helperEntry(
            OWNERSHIP.canAssignFor,
            "p_user uuid, p_role text, p_scope_id text",
            "boolean",
            [],
          ),
        ]
      : []),
    ...(custom
      ? [helperEntry(ASSIGNMENTS.custom, customArgs, "boolean", client)]
      : []),
    ...(custom && everyFor
      ? [
          helperEntry(
            ASSIGNMENTS.customFor,
            `p_user uuid, ${customArgs}`,
            "boolean",
            [],
          ),
        ]
      : []),
    helperEntry(OWNERSHIP.canAssignAny, anyArgs, "boolean", client),
    ...(database && (!custom || everyFor)
      ? [
          helperEntry(
            OWNERSHIP.canAssignAnyFor,
            `p_user uuid, ${anyArgs}`,
            "boolean",
            [],
          ),
        ]
      : []),
  ];
}

function activeRowManifest(
  row: RlsActiveRow | RlsSuspendedScope,
): SupabaseManifestActiveRow {
  const keep = "keep" in row ? keptKeys(row) : [];
  return {
    table: qualifySqlTable(row.table),
    id: row.id,
    ...(row.disabledAt === undefined ? {} : { disabledAt: row.disabledAt }),
    ...(row.status === undefined ? {} : { status: row.status }),
    ...(row.active === undefined ? {} : { active: row.active }),
    ...(keep.length === 0 ? {} : { keep }),
  };
}

function customRoleScope(
  roles: RlsCustomRoleTable | undefined,
): Pick<SupabaseManifestRls, "customRoleScope"> {
  if (roles?.scope === undefined) return {};
  return {
    customRoleScope: {
      table: qualifySqlTable(roles.table),
      column: roles.scope,
      ...(roles.globalScope === undefined ? {} : { global: roles.globalScope }),
    },
  };
}

/**
 * The `rls` settings a package writing SQL next to the helpers reads: custom
 * roles, global roles, suspension and assignment triggers.
 */
function rlsSettings(
  parts: Parts,
  config: PermDockConfig,
): Pick<
  SupabaseManifestRls,
  | "customRoles"
  | "customRoleTenant"
  | "customRoleScope"
  | "roles"
  | "suspension"
  | "assignments"
  | "apiKeys"
  | "supportSessions"
  | "tokenScopes"
  | "plans"
> {
  const rls = config.rls;
  const suspension = checkSuspension(rls?.suspension, parts.scopes);
  const scopes = Object.entries(suspension?.scopes ?? {});
  const assigned =
    rls?.assignments === undefined
      ? undefined
      : guardedTables(config, parts.scopes);
  return {
    customRoles: resolveAuthorize(config) === "database" && customRolesOn(rls),
    ...(rls?.customRoleWrites?.roles?.tenant === undefined
      ? {}
      : { customRoleTenant: rls.customRoleWrites.roles.tenant }),
    ...customRoleScope(rls?.customRoleWrites?.roles),
    ...(parts.roles === undefined
      ? {}
      : {
          roles: {
            table: qualifySqlTable(parts.roles.table),
            user: { column: parts.roles.user },
            role: parts.roles.role,
          },
        }),
    ...(suspension === undefined
      ? {}
      : {
          suspension: {
            ...(suspension.users === undefined
              ? {}
              : { users: activeRowManifest(suspension.users) }),
            ...(scopes.length === 0
              ? {}
              : {
                  scopes: Object.fromEntries(
                    scopes.map(([name, row]) => [name, activeRowManifest(row)]),
                  ),
                }),
            ...(suspension.memberships === undefined
              ? {}
              : { memberships: { keep: keptKeys(suspension.memberships) } }),
          },
        }),
    ...(assigned === undefined ? {} : { assignments: { tables: assigned } }),
    ...(rls?.apiKeys === undefined
      ? {}
      : { apiKeys: apiKeyFields(rls.apiKeys) }),
    ...(rls?.supportSessions === undefined
      ? {}
      : {
          supportSessions:
            rls.supportSessions === "better-supabase"
              ? "better-supabase"
              : {
                  table: qualifySqlTable(rls.supportSessions.table),
                  ...(rls.supportSessions.id === undefined
                    ? {}
                    : { id: rls.supportSessions.id }),
                  ...(rls.supportSessions.endedAt === undefined
                    ? {}
                    : { endedAt: rls.supportSessions.endedAt }),
                  ...(rls.supportSessions.expiresAt === undefined
                    ? {}
                    : { expiresAt: rls.supportSessions.expiresAt }),
                },
        }),
    ...(tokenScopesOn(rls?.tokenScopes) ? { tokenScopes: true } : {}),
    ...(typeof rls?.tokenScopes === "object" &&
    rls.tokenScopes.clients !== undefined &&
    Object.keys(rls.tokenScopes.clients).length > 0
      ? { tokenScopeClients: rls.tokenScopes.clients }
      : {}),
    ...(rls?.plans === undefined
      ? {}
      : {
          plans: {
            table: qualifySqlTable(rls.plans.table),
            tenant: rls.plans.tenant,
            plan: rls.plans.plan,
            ...(rls.plans.expiresAt === undefined
              ? {}
              : { expiresAt: rls.plans.expiresAt }),
            function: PLANS.tenantsWithPlan,
          },
        }),
  };
}

/** The `supabase/sdk` release `requires.capabilities` names features of. */
const CAPABILITY_MATRIX = "capability-matrix-v1.12.0";

function usesLiveSession(policy: Policy | undefined): boolean {
  return [
    ...(policy?.grants ?? []),
    ...(policy?.roles.flatMap((binding) => binding.grants) ?? []),
  ].some(
    (grant) =>
      hasConditionOp(grant.where, "liveSession") ||
      hasConditionOp(grant.check, "liveSession"),
  );
}

function requiredCapabilities(
  config: PermDockConfig,
  policy: Policy | undefined,
): SupabaseManifestRequires {
  const ids = new Set(["auth.session.get_claims"]);
  if (usesLiveSession(policy)) {
    ids.add("auth.session.get_user");
  }
  if (config.rls?.realtime !== undefined) {
    ids.add("realtime.subscriptions.private_channel");
  }
  for (const bucket of Object.values(config.rls?.storage?.buckets ?? {})) {
    if (bucket.read !== undefined) {
      ids.add("storage.file_buckets.download");
      ids.add("storage.file_buckets.list_files");
    }
    if (bucket.write !== undefined) {
      ids.add("storage.file_buckets.upload");
      ids.add("storage.file_buckets.update_file");
      ids.add("storage.file_buckets.move");
    }
    if (bucket.delete !== undefined) {
      ids.add("storage.file_buckets.remove");
    }
  }
  return { matrix: CAPABILITY_MATRIX, capabilities: [...ids].toSorted() };
}

/**
 * The declared roles the `defineSeeds` fixtures give a member, or without
 * fixture memberships every role at the root scope and every global role,
 * sorted.
 */
function fixtureRolesOf(
  policy: Policy,
  config: PermDockConfig,
  root: string,
): readonly string[] {
  const declared = new Set(policy.roles.map((binding) => binding.name));
  // `config.seeds` is only checked to be an object when the config loads.
  const fixtures: unknown =
    config.seeds === undefined
      ? undefined
      : Reflect.get(config.seeds, "fixtures");
  const entries: unknown = isRecord(fixtures)
    ? fixtures["memberships"]
    : undefined;
  const seeded = (Array.isArray(entries) ? entries : []).flatMap(
    (entry: unknown): string[] => {
      const held: unknown = isRecord(entry) ? entry["roles"] : undefined;
      return Array.isArray(held)
        ? held.filter((role): role is string => typeof role === "string")
        : [];
    },
  );
  const roles =
    seeded.length > 0
      ? seeded.filter((role) => declared.has(role))
      : policy.roles
          .filter((binding) => binding.on === undefined || binding.on === root)
          .map((binding) => binding.name);
  return [...new Set(roles)].toSorted();
}

/**
 * A hook manifest built without the policy: no `names` or `fixtureRoles`, so it
 * is never written. `permdock generate` reads its hook marker from one.
 */
export type SupabaseHookManifestDraft = Omit<
  SupabaseHookManifest,
  "names" | "fixtureRoles"
>;

/**
 * The manifest `supabase inspect` writes, before `withTableReads` fills
 * `rls.tableReads` and `rls.sharedFunctions` from the files on disk.
 */
export function manifestOf(
  parts: Parts,
  out: string,
  config: PermDockConfig,
  policy: Policy,
): SupabaseHookManifest {
  return {
    ...draftManifestOf(parts, out, config, policy),
    names: resolveNames(policy, config, {
      schema: parts.helpers.schema,
      tenantClaim: parts.tenantClaim,
    }),
    fixtureRoles: fixtureRolesOf(policy, config, parts.root),
  };
}

export function draftManifestOf(
  parts: Parts,
  out: string,
  config: PermDockConfig,
  policy?: Policy,
): SupabaseHookManifestDraft {
  const rls = config.rls;
  const ctx: RlsSqlContext = {
    dialect: "supabase",
    scopes: parts.scopes,
    tenantClaim: parts.tenantClaim,
    gucPrefix: rls?.gucPrefix ?? "app",
    tenantType: firstScopeType(rls?.scopeTypes, parts.scopes),
    ...(rls?.scopeTypes === undefined ? {} : { scopeTypes: rls.scopeTypes }),
  };
  const types = new Map(
    parts.scopes.map((scope) => [scope.name, scopeTypeOf(ctx, scope.name)]),
  );
  const helpers = helperList(parts, types);
  const scopes = parts.scopes.map((scope) => ({
    name: scope.name,
    type: types.get(scope.name) ?? "uuid",
    ...(scope.within === undefined ? {} : { within: scope.within }),
    ...(scope.manages === undefined ? {} : { manages: scope.manages }),
  }));
  const pure = { schema: parts.helpers.schema, scopes };
  return {
    $schema: SUPABASE_MANIFEST_SCHEMA,
    version: 2,
    hook: {
      schema: parts.schema,
      function: "custom_access_token_hook",
      out,
      ...(parts.before.length === 0 ? {} : { before: parts.before }),
      activeFrom: parts.activeFrom,
      ...(hookActiveTenant(parts.hook) === "request"
        ? { activeTenant: "request" }
        : {}),
    },
    helpers: {
      schema: parts.helpers.schema,
      functions: helpers.map((entry) => entry.name),
    },
    tenantClaim: parts.tenantClaim,
    budget: { bytes: parts.budget, measure: BUDGET_MEASURE },
    claims: hookClaims(parts),
    authzVersion: parts.version,
    ...(parts.version
      ? {
          authzVersionBump: {
            schema: parts.schema,
            function: AUTHZ_VERSION_BUMP,
            args: "p_users uuid[]",
          },
        }
      : {}),
    memberships: parts.sources.map((source) => source.sql.manifest),
    rls: {
      schema: parts.helpers.schema,
      mode: resolveAuthorize(config),
      tenantClaim: parts.tenantClaim,
      scopes,
      helpers: [
        ...helpers,
        ...(config.rls?.plans === undefined
          ? []
          : [
              {
                name: PLANS.tenantsWithPlan,
                args: "p_plan text",
                returns: `setof ${tenantTypeOf(ctx)}`,
                execute: ["authenticated"],
              },
            ]),
        ...trustedHelpers(parts, config, types, tenantTypeOf(ctx), policy),
      ],
      memberships: parts.helpers.memberships,
      ...rlsSettings(parts, config),
      tableReads: [],
      sharedFunctions: [],
      tenantPureHelpers: tenantPureHelpersOf(pure),
      permissionFilters: permissionFiltersOf(pure),
    },
    decidingColumns: decidingColumns(
      config,
      parts.attrs === undefined
        ? undefined
        : {
            ...(parts.attrs.table === undefined
              ? {}
              : { table: parts.attrs.table }),
            columns: parts.attrs.columns,
          },
      parts.hook.teams,
    ),
    markers: { hook: "v1", grants: "v1" },
    requires: requiredCapabilities(config, policy),
  };
}

type HookField =
  | "authzVersion"
  | "authzVersionBump"
  | "budget"
  | "claims"
  | "hook"
  | "memberships";

/** `SupabaseHookManifestDraft` without the token hook. */
export type SupabaseDatabaseManifestDraft = Omit<
  SupabaseDatabaseManifest,
  "names" | "fixtureRoles"
>;

/**
 * The manifest without the token hook: what a project with no `supabase.hook`
 * records.
 */
export function withoutHook<M extends SupabaseHookManifestDraft>(
  manifest: M,
): Omit<M, HookField> {
  const {
    hook: _hook,
    budget: _budget,
    claims: _claims,
    authzVersion: _authzVersion,
    authzVersionBump: _authzVersionBump,
    memberships: _memberships,
    ...rest
  } = manifest;
  return rest;
}

/**
 * The first line of the generated hook: fields `--check` compares before the
 * full text.
 */
export function hookMarker(manifest: SupabaseHookManifestDraft): string {
  return `${HOOK_MARKER} schema=${manifest.hook.schema} tenant=${manifest.tenantClaim} budget=${String(manifest.budget.bytes)} claims=${manifest.claims.map((claim) => claim.name).join(",")}`;
}

export function defaultOut(config: PermDockConfig): string {
  return config.supabase?.hook?.out ?? "supabase/permdock-hook.sql";
}
