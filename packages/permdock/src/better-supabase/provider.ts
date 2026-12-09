import type {
  AuthorizationMembership,
  AuthorizationPermission,
  AuthorizationProvider,
  AuthorizationRoleSource,
} from "better-supabase/contract";

import type { CatalogDocument } from "../catalog/types.ts";
import type { Permission } from "../core/permission-types.ts";
import type { PermissionKeyOf } from "../core/type-helpers.ts";
import type {
  SupabaseManifest,
  SupabaseManifestActiveRow,
  SupabaseManifestMembership,
  SupabaseManifestRole,
} from "../supabase/manifest.ts";
import type { BetterSupabaseActiveTenant } from "./active-tenant.ts";
import type { ProviderApprovers } from "./approvers.ts";

import { parseCatalog } from "../catalog/parse.ts";
import { freezeDeep } from "../core/freeze.ts";
import { delegatedScopeMap } from "../core/oauth-scopes.ts";
import { sqlIdent } from "../core/sql.ts";
import { hasTokenHook, parseSupabaseManifest } from "../supabase/manifest.ts";
import { activeTenantMismatch } from "./active-tenant.ts";
import { actionKeysOf } from "./provider-action-keys.ts";
import { providerFunctions } from "./provider-functions.ts";
import { tokenHookOf } from "./provider-hook.ts";
import { operationsOf } from "./provider-operations.ts";
import { fixtureRolesOf } from "./provider-personas.ts";
import { isRoleList, platformRolesOf, roleSourceOf } from "./provider-roles.ts";
import { tablesOf } from "./provider-tables.ts";
import { versionsOf, wildcardsOf } from "./provider-versions.ts";

type ProviderKey<P> = [P] extends [undefined]
  ? string
  : PermissionKeyOf<Exclude<P, undefined>>;

export type AuthorizationProviderOptions<P = undefined> = {
  /**
   * `permdock.manifest.json`, parsed or as JSON text, from `permdock supabase
   * inspect --out`.
   */
  readonly manifest: unknown;
  /**
   * `permissions.catalog.json` from `permdock catalog`. Without it the provider
   * lists no permissions, so better-supabase refuses every key in a bucket,
   * topic or module check.
   */
  readonly catalog?: unknown;
  /** The scope tenants are; defaults to the manifest's one root scope. */
  readonly scope?: string;
  /**
   * The permission that lets a user decide a tool call waiting for approval:
   * the `'ai-tool'` entry of `approvers` (`holder(approver)`) unless
   * `approvers` names one. The requester is never their own approver.
   */
  readonly approver?: Permission;
  /**
   * Who may approve each request kind, for better-supabase's `isApprover`:
   * `'ai-tool'`, `'support-session'` or the approvals block's `'<subject
   * type>.<action>'`, each mapped to `user()`, `holder()` or `anyOf()`
   * approvers. A kind it does not name has no provider approver, which for tool
   * calls and support sessions means nobody but the service role. Needs
   * `permdock_is_approver` from `rls.approvals`.
   */
  readonly approvers?: ProviderApprovers;
  readonly requestApprovers?: boolean;
  /**
   * Fill better-supabase's `isApproverMany` with
   * `permdock_approver_request_ids`, over the same kinds and `requestApprovers`
   * as `isApprover`, so the approvals block decides every pending request in
   * one call. Needs `permdock_approver_request_ids` in the manifest
   * (`rls.approvals`, PermDock 0.36 or later).
   */
  readonly isApproverMany?: boolean;
  /**
   * better-supabase's `blocks.permissions.activeTenant`. When the token hook
   * reads the active tenant from another place than better-supabase writes it,
   * `problems` names the `supabase.hook.activeFrom` to set. With `"resolver"`
   * the tenant comes from the request, so `tokenHook.activeOrganizationFrom`
   * stays unset and doctor BS409 has nothing to compare. A manifest with
   * `hook.activeTenant: "request"` states `"resolver"` itself.
   */
  readonly activeTenant?: BetterSupabaseActiveTenant;
  /**
   * Fill better-supabase's `rowsWith` (and `rowsWithFor` when the `_for`
   * helpers exist) from the `rls.rowHelpers` helpers the manifest names, so a
   * `config.recordTypes.<type>.permissions.<action>` entry with `rows` checks
   * the rows the caller holds a permission on.
   */
  readonly rowHelpers?: boolean;
  /**
   * Fill better-supabase's `tables` from the manifest's resource tables and the
   * catalog, so `share: "tenant"` cache entries can key on the grant. A table
   * is `tenant` when every select permission it checks is held at the tenant
   * scope alone with no row condition, else `row`. Needs `catalog`; doctor
   * BS428 checks each entry against the generated policies.
   */
  readonly tables?: boolean;
  /**
   * With `tables`, list a `row` table that has `tableReads[].tenantFor` as
   * `tenant` under those keys. Sound only with `authorizationHooks({ widened:
   * widenedKeys(manifest) })`, whose `shareKey` keeps a caller who holds none
   * of the keys per user; without it two such callers would share rows that
   * differ.
   */
  readonly widened?: boolean;
  /**
   * Fill better-supabase's `sharedFunctions` from the manifest's
   * `rls.sharedFunctions`, which `permdock supabase inspect` writes: the
   * functions that pass BS430 and read only `tenant` tables. Needs `tables:
   * true`; each entry's tables are `tenant` entries of `tables`, and doctor
   * BS430 checks the functions.
   */
  readonly sharedFunctions?: boolean;
  /**
   * Also list the two-argument helpers of `rls.tenantPureHelpers`
   * (`permdock_<root>_has(p_grant, p_tenant)` and
   * `permitted_<root>_permission_keys(p_id, p_keys)`) in better-supabase's
   * `permissionFilters`, with the position of their tenant argument, so a
   * shared function may pass its own tenant parameter to them. Off by default.
   */
  readonly tenantFilters?: boolean;
  /**
   * Also list the tenant scope's id-set helper,
   * `permitted_<tenant>_ids(p_grant)`, in better-supabase's
   * `permissionFilters`, so doctor BS213 counts a tenant column that a write
   * policy checks with it (`organization_id = any(array(select
   * permdock.permitted_organization_ids('<key>')))`, the form PermDock's own
   * policies use) as pinned. Off by default: the helper returns every tenant
   * where the caller holds the key, not only the active one, so it does not
   * meet the purity BS430 assumes of a permission filter. Turn it on only when
   * no `shares.functions` entry of the app calls it.
   */
  readonly tenantIdSets?: boolean;
  /**
   * Fill better-supabase's `roleIn` with `permdock_role_in`, which the manifest
   * lists with `rls.customRoles` in `database` mode, so the `membership_roles`
   * trigger refuses another tenant's custom role. Off by default.
   */
  readonly roleIn?: boolean;
  /**
   * Fill better-supabase's `portalSubjects` from the `<scope>.<action>` grants
   * of a portal scope. Off by default: better-supabase reads it for every
   * record-attached comment, note and attachment, so a contact's `<scope>.read`
   * would read internal notes on their own record unless the `inbox` block
   * hides them.
   */
  readonly portalSubjects?: boolean;
  /**
   * Fill better-supabase's `portalParties` from a portal scope. Default on;
   * `false` leaves it out.
   */
  readonly portalParties?: boolean;
  /**
   * Users better-supabase's access matrix signs in as, one pgTAP file each
   * (`providerPersonaTests`). `setup` creates the memberships and roles with
   * `{user}` and `{tenant}`; `permissions` are the keys the persona holds in
   * the tenant, and every other `sqlComplete` key is asserted denied. `'roles'`
   * is sent as written, with one `fixtureRoles` entry per role the manifest's
   * `fixtureRoles` names (the `defineSeeds` fixtures), or per catalog role at
   * the tenant scope and global role without it. An array is the personas as
   * written.
   */
  readonly personas?: "roles" | readonly ProviderPersona[];
  /**
   * Names `permdock_subject()` as `functions.subject` and
   * `permdock_subject(p_tenant)` as `functions.subjectForTenant`. Default on
   * when the manifest lists the helper. `false` leaves both out.
   */
  readonly subject?: boolean;
  /**
   * Fills `platformRoles` from `rls.roles`. Default on when that table is a
   * column. `false` leaves it out.
   */
  readonly platformRoles?: boolean;
  /**
   * `doctor.timeoutMs` for the `permdock doctor --format findings` run
   * better-supabase's doctor makes (BS705); better-supabase stops it after
   * 60,000 ms by default. `doctor.cwd` is the folder of `permdock.config.ts`,
   * relative to the better-supabase project, passed as `--cwd`; it defaults to
   * the manifest's `project.dir`, which `permdock supabase inspect` writes when
   * the config sits in another folder, such as `packages/identity`.
   */
  readonly doctor?: { readonly timeoutMs?: number; readonly cwd?: string };
  /**
   * The permission tree the catalog was generated from. It types the provider's
   * keys; the catalog still supplies the entries.
   */
  readonly permissions?: P;
};

/** One `personas` entry of better-supabase's `AuthorizationProvider`. */
export type ProviderPersona = {
  readonly name: string;
  readonly setup: string;
  readonly claims?: Readonly<Record<string, unknown>>;
  readonly permissions: readonly string[];
};

type DisabledRow = NonNullable<
  NonNullable<AuthorizationProvider["suspension"]>["user"]
>;

/**
 * Postgres aliases of the id types better-supabase reads (`uuid`, `text`,
 * `bigint`, `integer`), matching its `moduleIdType` from `better-supabase/sql`,
 * which this runtime entry does not import.
 */
const ID_TYPES: Readonly<Record<string, string>> = {
  uuid: "uuid",
  text: "text",
  varchar: "text",
  "character varying": "text",
  bigint: "bigint",
  int8: "bigint",
  integer: "integer",
  int: "integer",
  int4: "integer",
};

/** The command better-supabase's doctor runs, its findings joining BS705. */
const DOCTOR_COMMAND = ["permdock", "doctor", "--format", "findings"] as const;

/** A `doctor.cwd` that names a folder of the project: relative and not empty. */
function projectFolder(cwd: string): boolean {
  return (
    cwd.trim() !== "" &&
    !cwd.startsWith("/") &&
    !cwd.startsWith("\\") &&
    !/^[A-Za-z]:/u.test(cwd)
  );
}

function doctorCommand(cwd: string | undefined): readonly string[] {
  return cwd === undefined || cwd === "."
    ? DOCTOR_COMMAND
    : [...DOCTOR_COMMAND, "--cwd", cwd];
}

function doctorOf(
  options: AuthorizationProviderOptions["doctor"],
  project: string | undefined,
  problems: string[],
): NonNullable<AuthorizationProvider["doctor"]> {
  let cwd = options?.cwd ?? project;
  if (cwd !== undefined && !projectFolder(cwd)) {
    problems.push(
      `doctor.cwd is "${cwd}"; pass the folder of permdock.config.ts relative to the better-supabase project, such as "packages/identity".`,
    );
    cwd = undefined;
  }
  const command = doctorCommand(cwd);
  const timeoutMs = options?.timeoutMs;
  if (timeoutMs === undefined) return { command };
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    problems.push(
      `doctor.timeoutMs is ${String(timeoutMs)}; pass a positive whole number of milliseconds.`,
    );
    return { command };
  }
  return { command, timeoutMs };
}

function tenantScopeOf(
  manifest: SupabaseManifest,
  explicit: string | undefined,
): string {
  const names = manifest.rls.scopes.map((scope) => scope.name);
  if (explicit !== undefined) {
    if (!names.includes(explicit)) {
      throw new TypeError(
        `PermDock: scope "${explicit}" is not in the manifest's rls.scopes (${names.join(", ")}).`,
      );
    }
    return explicit;
  }
  const roots = manifest.rls.scopes.filter(
    (scope) => scope.within === undefined && scope.manages === undefined,
  );
  const [root] = roots;
  if (root === undefined || roots.length > 1) {
    const listed = roots.map((scope) => scope.name).join(", ");
    throw new TypeError(
      `PermDock: the manifest has ${roots.length} root scopes (${listed === "" ? "none" : listed}), so it can't tell which scope tenants are. Pass { scope } with one of ${names.join(", ")}.`,
    );
  }
  return root.name;
}

function covers(
  membership: SupabaseManifestMembership,
  scope: string,
): boolean {
  return !("value" in membership.scope) || membership.scope.value === scope;
}

/** `source` as better-supabase reads it, for a source that covers `scope`. */
function membershipOf(
  source: SupabaseManifestMembership,
  scope: string,
  problems: string[],
): AuthorizationMembership | undefined {
  if ("through" in source.user) {
    problems.push(
      `${source.table} reads its user id through ${source.user.through.table}, which better-supabase's membership reads don't follow.`,
    );
    return undefined;
  }
  return {
    table: source.table,
    userColumn: source.user.column,
    scope:
      "column" in source.scope
        ? { column: source.scope.column }
        : { value: scope },
    idColumn: source.id.column,
    ...(source.disabledAt === undefined
      ? {}
      : { disabledAt: source.disabledAt.column }),
    ...rolesTableOf(source),
  };
}

/**
 * The role set a member's roles come from, one row per scope id, user and role:
 * a role read through a reference over several columns.
 */
function rolesTableOf(source: SupabaseManifestMembership): {
  readonly rolesTable?: string;
} {
  const roles: readonly SupabaseManifestRole[] = isRoleList(source.role)
    ? source.role
    : [source.role];
  for (const role of roles) {
    if ("through" in role && role.through.on !== undefined) {
      return { rolesTable: role.through.table };
    }
  }
  return {};
}

function disabledRow(row: SupabaseManifestActiveRow): DisabledRow {
  return {
    table: row.table,
    id: row.id,
    ...(row.disabledAt === undefined ? {} : { disabledAt: row.disabledAt }),
    ...(row.status === undefined || row.active === undefined
      ? {}
      : { status: row.status, active: row.active }),
  };
}

function permissionsOf(
  catalog: CatalogDocument,
  scopes: ReadonlySet<string>,
): AuthorizationPermission[] {
  return catalog.permissions.map((permission) => {
    const granted = new Set<string>();
    for (const grant of catalog.grants ?? []) {
      if (
        grant.permission === permission.key &&
        typeof grant.scope === "string" &&
        scopes.has(grant.scope)
      ) {
        granted.add(grant.scope);
      }
    }
    return {
      key: permission.key,
      sqlComplete: !permission.rowConditions,
      ...(granted.size > 0 ? { scopes: [...granted].toSorted() } : {}),
      ...(permission.levels === undefined || permission.levels.length === 0
        ? {}
        : { levels: permission.levels }),
    };
  });
}

/**
 * The tenant scope's id-set helpers the manifest lists, by `schema.name`: each
 * `permitted_<tenant>_ids` that takes one grant key and returns a set of ids,
 * as the RLS generator writes it for `rls.scopes[0]`. Read from `rls.helpers`,
 * so the list follows what `permdock generate` wrote.
 */
function tenantIdSetHelpers(
  rls: Pick<SupabaseManifest["rls"], "schema" | "scopes" | "helpers">,
): readonly string[] {
  const root = rls.scopes[0]?.name;
  if (root === undefined) {
    return [];
  }
  const name = `permitted_${root}_ids`;
  return rls.helpers
    .filter(
      (helper) =>
        helper.name === name &&
        helper.args.split(",").length === 1 &&
        /^p_grant\s+text$/u.test(helper.args.trim()) &&
        helper.returns.startsWith("setof "),
    )
    .map((helper) => `${rls.schema}.${helper.name}`);
}

/** One entry of better-supabase's `permissionFilters`. */
type PermissionFilter = {
  readonly keyArgument: number;
  readonly tenantArgument?: number;
};

/**
 * better-supabase's `permissionFilters`: the one-argument helpers in
 * `rls.permissionFilters`, by `schema.name`. With `tenantFilters`, also the
 * two-argument helpers of `rls.tenantPureHelpers`, each with the position of
 * its tenant argument, which better-supabase checks against the shared
 * function's own tenant parameter.
 */
function permissionFiltersOf(
  rls: Pick<
    SupabaseManifest["rls"],
    "permissionFilters" | "tenantPureHelpers" | "schema" | "scopes" | "helpers"
  >,
  tenantFilters: boolean,
  tenantIdSets: boolean,
): Readonly<Record<string, PermissionFilter>> | undefined {
  const entries: (readonly [string, PermissionFilter])[] = [
    ...rls.permissionFilters.map(
      (filter) => [filter.name, { keyArgument: filter.keyPosition }] as const,
    ),
    ...(tenantIdSets
      ? tenantIdSetHelpers(rls).map(
          (name) => [name, { keyArgument: 0 }] as const,
        )
      : []),
    ...(tenantFilters
      ? rls.tenantPureHelpers.map(
          (helper) =>
            [
              helper.name,
              {
                keyArgument: helper.keyPosition,
                // Each tenant-pure helper takes the key and the tenant, so the
                // tenant is the other of its two arguments.
                tenantArgument: helper.keyPosition === 0 ? 1 : 0,
              },
            ] as const,
        )
      : []),
  ];
  return entries.length === 0 ? undefined : Object.fromEntries(entries);
}
/**
 * better-supabase's `delegation.scopes`, the same map `rls.tokenScopes`
 * compiles.
 */
function delegatedScopes(
  catalog: CatalogDocument | undefined,
): Record<string, string[]> {
  return delegatedScopeMap(catalog?.permissions ?? [], catalog?.oauthScopes);
}

/**
 * better-supabase's `authorization` config value, built from PermDock's
 * manifest and catalog: the scopes, the the RLS generator helpers as SQL
 * templates (`providerFunctions`), the membership tables, suspension rows, the
 * token hook and every catalog key with `sqlComplete` set from its
 * `rowConditions` and `levels` from the catalog. `isApprover` is set with
 * `approvers` or `approver` and `permdock_is_approver`: `approver` fills its
 * `'ai-tool'` entry. `personas: 'roles'` is sent as written, with the
 * `fixtureRoles` the manifest names. Throws when the manifest or catalog is
 * invalid, or when the tenant scope is ambiguous.
 */
export function authorizationProvider<P = undefined>(
  options: AuthorizationProviderOptions<P>,
): AuthorizationProvider<ProviderKey<P>> {
  const manifest = parseSupabaseManifest(options.manifest);
  const catalog =
    options.catalog === undefined ? undefined : parseCatalog(options.catalog);
  const rls = manifest.rls;
  const problems: string[] = [];
  if (catalog === undefined) {
    problems.push(
      "No catalog: better-supabase cannot check that the permission keys its SQL modules use (ai_chat, workflow, inbox and the rest) exist. Pass `catalog`.",
    );
  }
  if (options.personas === "roles" && catalog === undefined) {
    problems.push(
      "personas: 'roles' needs a catalog of the policy's roles. Pass `catalog`.",
    );
  }
  const activeFrom =
    hasTokenHook(manifest) && manifest.hook.activeTenant !== "request"
      ? manifest.hook.activeFrom
      : undefined;
  if (options.activeTenant !== undefined && activeFrom !== undefined) {
    const mismatch = activeTenantMismatch(
      activeFrom,
      manifest.tenantClaim,
      options.activeTenant,
    );
    if (mismatch !== undefined) problems.push(mismatch);
  }
  if (options.tables === true && catalog === undefined) {
    problems.push(
      "tables: true needs a catalog to tell which permissions a table's select policy checks. Pass `catalog`.",
    );
  }
  const tenantScope = tenantScopeOf(manifest, options.scope);
  const tables =
    options.tables === true && catalog !== undefined
      ? tablesOf(manifest, catalog, tenantScope, options.widened === true)
      : undefined;
  if (options.sharedFunctions === true && options.tables !== true) {
    problems.push(
      "sharedFunctions: true needs tables: true, because each listed table must be a `tenant` entry of `tables`.",
    );
  }
  const permissionFilters = permissionFiltersOf(
    rls,
    options.tenantFilters === true,
    options.tenantIdSets === true,
  );
  const sharedFunctions =
    options.sharedFunctions === true &&
    options.tables === true &&
    rls.sharedFunctions.length > 0
      ? Object.fromEntries(
          rls.sharedFunctions.map((entry) => [
            entry.function,
            { tables: entry.tables, permissions: entry.permissions },
          ]),
        )
      : undefined;
  const scopeNames = rls.scopes.map((scope) => scope.name);
  const schema = sqlIdent(rls.schema);
  const rootTenant =
    rls.scopes.find((scope) => scope.name === tenantScope)?.within ===
    undefined;
  const assignAny = rls.customRoles === true && rootTenant;
  const { functions, requires, canAssign } = providerFunctions({
    manifest,
    catalog,
    options,
    tenantScope,
    rootTenant,
    assignAny,
    problems,
  });
  const memberships: AuthorizationMembership[] = [];
  const roleSources: AuthorizationRoleSource[] = [];
  for (const source of rls.memberships) {
    if (!covers(source, tenantScope)) continue;
    const membership = membershipOf(source, tenantScope, problems);
    if (membership) memberships.push(membership);
    const roleSource = roleSourceOf(manifest, source, catalog);
    if (roleSource) roleSources.push(roleSource);
  }
  const users = rls.suspension?.users;
  const tenants = rls.suspension?.scopes?.[tenantScope];
  const platformRoles =
    options.platformRoles === false
      ? undefined
      : platformRolesOf(manifest, schema, assignAny && canAssign);
  const operations =
    catalog === undefined ? {} : operationsOf(catalog, tenantScope, problems);
  const actionKeys =
    catalog === undefined ? undefined : actionKeysOf(catalog, problems);
  const versions = versionsOf(manifest);
  const wildcards = wildcardsOf(catalog);
  const delegated = delegatedScopes(catalog);
  const interactiveOnly = (catalog?.permissions ?? [])
    .filter((permission) => permission.meta["interactiveOnly"] === true)
    .map((permission) => permission.key)
    .toSorted();
  const scopes = rls.scopes.map((scope) => {
    const idType =
      ID_TYPES[scope.type.trim().toLowerCase().replaceAll(/\s+/gu, " ")];
    if (idType === undefined) {
      problems.push(
        `Scope "${scope.name}" has ids of type ${scope.type}; better-supabase reads uuid, text, bigint and integer ids.`,
      );
    }
    return scope.within === undefined
      ? { name: scope.name, idType: idType ?? scope.type }
      : {
          name: scope.name,
          idType: idType ?? scope.type,
          parent: scope.within,
        };
  });
  const fixtureRoles =
    options.personas === "roles" && catalog !== undefined
      ? fixtureRolesOf(manifest, catalog, tenantScope, problems)
      : undefined;
  const personas =
    options.personas === "roles"
      ? fixtureRoles === undefined
        ? undefined
        : "roles"
      : options.personas?.length === 0
        ? undefined
        : options.personas;
  // SAFETY: a catalog built from `permissions` uses that tree's keys; without the tree the keys stay strings.
  return freezeDeep({
    apiVersion: 1,
    name: "PermDock",
    scopes,
    tenantScope,
    functions,
    requires:
      versions === undefined ? requires : [...requires, ...versions.requires],
    ...(catalog
      ? { permissions: permissionsOf(catalog, new Set(scopeNames)) }
      : {}),
    ...(memberships.length > 0 ? { memberships } : {}),
    ...(users || tenants
      ? {
          suspension: {
            ...(users ? { user: disabledRow(users), userKey: users.id } : {}),
            ...(tenants ? { tenant: disabledRow(tenants) } : {}),
          },
        }
      : {}),
    ...(roleSources.length > 0 ? { roleSources } : {}),
    ...(platformRoles === undefined ? {} : { platformRoles }),
    ...(personas === undefined ? {} : { personas }),
    ...(fixtureRoles === undefined ? {} : { fixtureRoles }),
    ...(Object.keys(operations).length > 0 ? { operations } : {}),
    ...(actionKeys === undefined ? {} : { actionKeys }),
    ...(versions === undefined ? {} : { versions: versions.versions }),
    ...(wildcards === undefined ? {} : { wildcards }),
    ...(tables === undefined ? {} : { tables }),
    ...(sharedFunctions === undefined ? {} : { sharedFunctions }),
    ...(permissionFilters === undefined ? {} : { permissionFilters }),
    ...(Object.keys(delegated).length > 0 || interactiveOnly.length > 0
      ? {
          delegation: {
            ...(Object.keys(delegated).length > 0 ? { scopes: delegated } : {}),
            ...(interactiveOnly.length > 0 ? { interactiveOnly } : {}),
          },
        }
      : {}),
    decidingColumns: manifest.decidingColumns,
    ...(hasTokenHook(manifest)
      ? { tokenHook: tokenHookOf(manifest, options.activeTenant) }
      : {}),
    doctor: doctorOf(options.doctor, manifest.project?.dir, problems),
    ...(problems.length > 0 ? { problems } : {}),
  }) as AuthorizationProvider<ProviderKey<P>>;
}
