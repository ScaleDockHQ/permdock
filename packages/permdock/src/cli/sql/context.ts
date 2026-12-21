import type { Scope } from "../../core/scopes.ts";
import type { ResourceNode } from "../../index.ts";
import type { SqlMembershipSource } from "../../supabase/sources.ts";
import type {
  GlobalRoles,
  RlsActions,
  RlsAssignmentTable,
  RlsCustomRoleAudit,
  RlsCustomRoleTable,
  RlsDialect,
  RlsMemberships,
  RlsMembershipTable,
  RlsQualifierTable,
  RlsSuspension,
  RlsTenantAuthentication,
} from "../types.ts";
import type { ResolvedVia } from "./tables.ts";

import { SQL_IDENT } from "../../core/sql.ts";

export const CLAIM: RegExp = SQL_IDENT;

/** A memo kept for the transaction instead of the statement. */
export type MemoSpan = {
  /** SQL that reads the caller's stored authorization version. */
  readonly version?: string;
  /** The hook's `permdock_authz_version` table, quoted, when `version` is set. */
  readonly versionTable?: string;
};

export type ResolvedRlsManages = {
  readonly scope: string;
  readonly manages: string;
  readonly table: string;
  readonly column: string;
  readonly id: string;
  readonly columns?: readonly string[];
};

export type ResolvedSupportSessions =
  | { readonly mode: "better-supabase" }
  | {
      readonly mode: "table";
      readonly table: string;
      readonly id: string;
      readonly endedAt: string;
      readonly expiresAt: string;
    };

/**
 * `rls.plans` resolved: the table quoted as written, plus the declared plan
 * names.
 */
export type ResolvedRlsPlans = {
  readonly table: string;
  readonly tenant: string;
  readonly plan: string;
  readonly expiresAt?: string;
  /** The plan keys the policy declares; any other name holds nothing. */
  readonly declared: readonly string[];
  /** Declared `default: true` plans and any `excludedBy` blockers. */
  readonly defaults?: readonly {
    readonly key: string;
    readonly excludedBy: readonly string[];
  }[];
};

export type RlsSqlContext = {
  readonly dialect: RlsDialect;
  /**
   * `rls.anonymousSignIns`: `'deny'` keeps an `is_anonymous` token out of every
   * branch but `anyone()`'s.
   */
  readonly anonymousSignIns?: "deny";
  /**
   * The policy's scopes in order (the implicit `tenant` / `team` pair when it
   * declares none).
   */
  readonly scopes: readonly Scope[];
  readonly memberships?: RlsMemberships;
  /**
   * `database` mode: the `tableMembershipSource` / `junctionMembershipSource`
   * sources the helpers read for a scope `memberships` maps no table for (the
   * same SQL the hook runs).
   */
  readonly sources?: readonly SqlMembershipSource[];
  /**
   * `rls.membershipSources ?? supabase.hook.memberships` in either mode: what
   * `member_<scope>_ids_for(p_user)` reads for a scope `memberships` maps no
   * table for.
   */
  readonly memberSources?: readonly SqlMembershipSource[];
  /**
   * `supabase.hook.teams`: the table `member_team_ids_for` reads when no team
   * scope already has that helper.
   */
  readonly hookTeams?: {
    readonly table: string;
    readonly user: string;
    readonly team: string;
    readonly tenant?: string;
    readonly disabledAt?: string;
  };
  /**
   * `supabase.hook.security`: `member_team_ids_for` is granted to
   * `supabase_auth_admin` only for an `invoker` hook, which is the default.
   */
  readonly hookSecurity?: "invoker" | "definer";
  readonly tenantClaim: string;
  /**
   * Scopes whose `member_<scope>_ids(p_roles text[])` overload `rls.migrate`'s
   * `role` helpers rewrite to.
   */
  readonly roleMemberScopes?: readonly string[];
  /**
   * `rls.roleValues`: a legacy role value to the PermDock role it is; the
   * `role` shim maps through it.
   */
  readonly roleValues?: Readonly<Record<string, string>>;
  /**
   * SQL for the subject's user id in place of the dialect's (`auth.uid()`):
   * `p_user` inside a `_for` helper, which answers for a user the caller
   * names.
   */
  readonly subjectId?: string;
  /**
   * The `_for` helpers name their user (`p_user`), so the delegated-token gate
   * on global grants does not apply to them.
   */
  readonly namedUser?: boolean;
  /** `rls.settings`: per-tenant setting table for `tenant.settings.<key>` refs. */
  readonly settings?: {
    readonly table: string;
    readonly tenant: string;
    readonly key: string;
    readonly value: string;
  };
  /**
   * `rls.approvals.grants: true`: compile approval grants against the approval
   * store table so approved, unconsumed requests pass RLS.
   */
  readonly approvalGrants?: { readonly table: string };
  /**
   * `'all'` (`rls.tenants`): the helpers and `memberOf` checks admit every
   * tenant the subject holds a membership in, ignoring the tenant claim. Unset,
   * they narrow to the tenant claim when the token carries one.
   */
  readonly tenants?: "all";
  readonly grantSet?: true;
  readonly grantKeys?: string;
  readonly claimsFirst?: true;
  readonly gucPrefix: string;
  /** `rls.actions`: verb to SQL command overrides. */
  readonly actions?: RlsActions;
  /** Resources `rls.tables` marks `false`: every action compiles as `'none'`. */
  readonly tableless?: ReadonlySet<string>;
  /**
   * Resources that log reads (`resource(…, { audit })`): a `select` grant with
   * `purpose` compiles, checking the purpose the read function sets.
   */
  readonly loggedReads?: ReadonlySet<string>;
  readonly inlineFunctions?: boolean;
  /**
   * Schema of `role_permissions` and the RLS helpers (`permdock_has`,
   * `permitted_<scope>_ids`). Default `permdock`, a schema the Data API does
   * not expose.
   */
  readonly schema?: string;
  /**
   * `rls.seeds: 'function'`: the `role_permissions` rows are written by
   * `<schema>.seed()`; `'view'`: `role_permissions` is a view over them.
   */
  readonly seeds?: "function" | "view";
  /**
   * `rls.staticGrants: 'ref'`: with `seeds: 'view'`, the view reads the pinned
   * policy bundle instead of a `values` list.
   */
  readonly staticGrants?: "ref";
  /**
   * Where the helpers read roles and memberships: tables (`database`) or claims
   * (`jwt`, the default).
   */
  readonly authorize?: "database" | "jwt";
  /** Claim holding the global role (string or array). Default `user_role`. */
  readonly roleClaim?: string;
  /**
   * Postgres type of the tenant column; the tenant claim is cast to it. Default
   * `uuid`.
   */
  readonly tenantType?: string;
  /**
   * Postgres type of each scope's id column, by name or `tenant` / `team`
   * alias; overrides `tenantType`.
   */
  readonly scopeTypes?: Readonly<Record<string, string>>;
  /**
   * `rls.memo: 'better-supabase'`: the helper memos call
   * `better_supabase.memo_get` and `memo_set`.
   */
  readonly memo?: "better-supabase";
  /** `rls.memo: 'none'`: no helper writes a memo, so every helper is plain SQL. */
  readonly noMemo?: true;
  /**
   * `rls.memoLifetime: 'transaction'`: the memo key drops the statement start
   * and holds the claims hash and, when set, the stored version (`version` is
   * the SQL that reads it).
   */
  readonly memoSpan?: MemoSpan;
  /**
   * Row predicates read a memoized helper's stored ids and call it only on a
   * miss, so one statement enters the helper once per key.
   */
  readonly reuseMemo?: true;
  /**
   * Relation helpers a row predicate must enter once per statement. Filled
   * while compiling that predicate; an `or` would otherwise skip the call.
   */
  readonly memoTouches?: {
    readonly scope: string;
    readonly keySql: string;
    readonly call: string;
  }[];
  /** `rls.idTypes`: the id type of the row helpers, by resource and `"*"`. */
  readonly idTypes?: Readonly<Record<string, string>>;
  /**
   * Set when custom roles compile: the helpers also resolve tenant-defined
   * roles, bounded by the ceiling of `assignable` declared roles.
   */
  readonly customRoles?: {
    readonly declared: readonly string[];
    readonly assignable: readonly string[];
    /**
     * Former key to current key; a stored custom-role entry under a former key
     * resolves like the current one.
     */
    readonly renamed?: Readonly<Record<string, string>>;
    /**
     * Every declared permission key: a saved entry naming another key is
     * `unknown-permission`.
     */
    readonly permissions?: readonly string[];
    /**
     * Keys of permissions with `meta.manageRoles`: holding one lifts the
     * hand-out check, as in-process.
     */
    readonly manage?: readonly string[];
    /**
     * Keys of which the caller must hold one before any custom-role write
     * (`rls.customRoleWrites.requires`).
     */
    readonly requires?: readonly string[];
    /**
     * The application's roles table whose renames, moves and deletes cascade to
     * the custom-role tables (`rls.customRoleWrites.roles`).
     */
    readonly table?: RlsCustomRoleTable;
    /**
     * The function the by-id writers call after a save
     * (`rls.customRoleWrites.audit`).
     */
    readonly audit?: RlsCustomRoleAudit;
    /**
     * Set when a resource declares levels: stored allows may carry a level
     * (`custom_role_permissions.level`, `key@level` in claims), and the
     * assignable roles' grants get one `<grant key>@<level>` key per level the
     * role's allow reaches.
     */
    readonly levels?: true;
    /**
     * `(permission, level, declaration order)` for resources with
     * `orderedLevels`. A stored level also holds every level declared before
     * it. Absent when no resource orders its levels.
     */
    readonly levelOrder?: readonly (readonly [string, string, number])[];
    /**
     * Resources with a `qualifier`: stored allows of their instance permissions
     * may carry a value (`custom_role_permissions.qualifier`, `key@value` as an
     * entry), compiled to `<grant key>@<value>`.
     */
    readonly qualifiers?: readonly RlsQualifierPlan[];
    /**
     * The sync triggers (`rls.customRoles.from.sync`) as SQL, built from the
     * legacy tables.
     */
    readonly sync?: string;
    /**
     * Set when the hook broadcasts: an edit sends one message per edited tenant
     * on its `authz-tenant:<tenant>` topic, and one on `topic` for the shared
     * and platform roles.
     */
    readonly broadcast?: { readonly topic: string };
    /**
     * Qualified `permdock_bump_authz_version_for` function when the hook keeps
     * `authz_ver`, so editing a managing-scope custom role bumps that scope's
     * members.
     */
    readonly versionBump?: string;
  };
  /**
   * Set when link capabilities compile: resource-scoped grants also get `anon`
   * branches.
   */
  readonly capabilities?: true;
  readonly apiKeys?: ApiKeysPlan;
  /**
   * `rls.liveSessions`: the session check of the restrictive policy on the
   * tables PermDock creates for `authenticated`.
   */
  readonly liveSessions?: "better-supabase" | "permdock";
  /** `rls.tokenScopes`: the scope-to-keys map a delegated token is narrowed by. */
  readonly tokenScopes?: TokenScopesPlan;
  readonly interactiveOnly?: readonly string[];
  /**
   * Managing scopes mapped to the root table and managing column
   * (`rls.manages`).
   */
  readonly manages?: readonly ResolvedRlsManages[];
  /** Support-session liveness source (`rls.supportSessions`). */
  readonly supportSessions?: ResolvedSupportSessions;
  /**
   * Session kind to forbidden permission keys, from
   * `scopes.<name>.support.forbid`.
   */
  readonly supportForbids?: Readonly<Record<string, readonly string[]>>;
  /**
   * Role ownership rules (`for`, `assigns`, `min`, `max`, `transferOnly`), when
   * any role declares one.
   */
  readonly ownership?: RlsOwnership;
  /**
   * `rls.contacts`: a membership of the kind `via` keeps a write key only
   * through a role whose `for` lists that kind, as a contact does in process.
   */
  readonly contacts?: RlsContacts;
  /**
   * Scopes whose holder-count and transfer-only triggers
   * `rls.ownershipTriggers` leaves out; `'all'` for every scope.
   */
  readonly skipOwnershipTriggers?: "all" | readonly string[];
  /**
   * `rls.assignments`: assignment triggers on the membership tables, the
   * global-roles table and these extra tables.
   */
  readonly assignments?: {
    readonly tables: readonly RlsAssignmentTable[];
    readonly ownRole?: "refuse" | Readonly<Record<string, "refuse">>;
  };
  /**
   * Postgres types of the current table's columns, read from the resource
   * schema (`columnTypesOf`). A claim compared with a typed column is cast to
   * that type; a column without an entry compares as text.
   */
  readonly columnTypes?: Readonly<Record<string, string>>;
  /**
   * Array columns of the table, each with its item type: `contains` on one
   * compiles to `v = any(col)`.
   */
  readonly arrayColumns?: Readonly<Record<string, string>>;
  /**
   * Active-row tables; scope keys are declared names (`checkSuspension`
   * resolves aliases).
   */
  readonly suspension?: RlsSuspension;
  /** `rls.plans`, for `plan()` grantees and `tenants_with_plan`. */
  readonly plans?: ResolvedRlsPlans;
  /**
   * The permission key of the grant being compiled, for the suspension `keep`
   * of its inline checks.
   */
  readonly permission?: string;
  /**
   * `rls.roles`: the app's global-roles table, in place of the generated
   * `user_roles`.
   */
  readonly roles?: GlobalRoles;
  /** Set when field views compile: grant keys also split by field set. */
  readonly fields?: "views" | "mask";
  /** Set with `rls.fieldWrites`: write grants split by field set too. */
  readonly fieldWrites?: true;
  /**
   * `rls.tables` entries with `via`, by resource: policies filter on the
   * parent's id through `via.helper`.
   */
  readonly vias?: Readonly<Record<string, ResolvedVia>>;
  /** Graph grants: the closure depth kept for each walked resource. */
  readonly graph?: {
    readonly closures: Readonly<Record<string, number>>;
    /** The policy's resources, for link hops. */
    readonly resources?: ReadonlyMap<string, ResourceNode>;
    /** The table of each resource, as `rls.tables` maps it. */
    readonly tables?: Readonly<Record<string, string>>;
  };
  readonly candidates?: string;
  /** `rls.tenantAuthentication`, validated. */
  readonly tenantAuthentication?: RlsTenantAuthentication;
  /**
   * The `relation()` selectors the policy's `approval.excludes` names, as
   * `permdock_approver_excluded` can read them in SQL: a resource and a
   * relation read through `permitted_<resource>_ids`. A selector with `through`
   * or `depth` is not listed, so the helper treats it as held.
   */
  readonly approvalExcludes?: readonly {
    readonly resource: string;
    readonly relation: string;
  }[];
};

export type ApiKeysPlan = {
  readonly claim: string;
  readonly scopes: string;
  readonly tenant: string;
  readonly roles: string;
  readonly serviceRoles: readonly string[];
  readonly renamed?: Readonly<Record<string, string>>;
};

export type TokenScopesPlan = {
  /**
   * Each OAuth scope to the permission keys it reaches, from
   * `delegatedScopeMap`.
   */
  readonly scopes: Readonly<Record<string, readonly string[]>>;
  /**
   * The scopes each OAuth `client_id` may use, `'*'` for every client not
   * named; `true` allows every scope. From `rls.tokenScopes.clients`, with
   * `'*'` defaulting to the policy's `oauthScopes` scopes.
   */
  readonly clients: Readonly<Record<string, true | readonly string[]>>;
  /**
   * With `rls.tokenScopes: { delegations: true }`: the keys an OAuth client
   * token reaches through policy delegations.
   */
  readonly delegated?: DelegatedKeys;
};

/**
 * Delegated keys: `all` for every OAuth client (absent when no delegation names
 * every client), `clients` by client id. Kept apart so no client id can stand
 * for every client.
 */
export type DelegatedKeys = {
  readonly all?: readonly string[];
  readonly clients: Readonly<Record<string, readonly string[]>>;
};

/** What `rls.contacts` narrows, as the SQL generator needs it. */
export type RlsContacts = {
  /** The membership kind (`via`) of a contact. */
  readonly via: string;
  /** The permission keys that write: those without a read-only hint. */
  readonly writeKeys: readonly string[];
  /** The roles whose `for` lists `contact`: a contact may write through them. */
  readonly roles: readonly string[];
  /** `rls.contacts.table`: the users who are contacts, quoted as written. */
  readonly principals?: { readonly table: string; readonly user: string };
};

/** The policy's role ownership rules as the SQL generator needs them. */
export type RlsOwnership = {
  /** Role name to the membership kinds (`via`) that may hold it. */
  readonly kinds: Readonly<Record<string, readonly string[]>>;
  /**
   * The advisor kinds: a membership of one holds only the roles whose `for`
   * lists it, and nothing without `expires_at`.
   */
  readonly closed?: readonly string[];
  /**
   * Who assigns what: the assigner's scope (or `global`) is the target role's
   * scope or an ancestor of it. `at` is the target role's own scope, or
   * `global` for a global role, which only a global assigner may assign.
   */
  readonly assigns: readonly {
    readonly assigner: string;
    readonly scope: string;
    readonly role: string;
    readonly at: string;
  }[];
  /** Roles whose holder count per scope instance is constrained. */
  readonly counted: readonly {
    readonly role: string;
    readonly scope: string;
    readonly min: number;
    readonly max?: number;
    readonly transferOnly: boolean;
  }[];
  /**
   * Pairs of roles of one scope (`exclusiveWith`, either direction) that one
   * person may not hold together in one instance. `a` sorts before `b`.
   */
  readonly exclusive?: readonly {
    readonly a: string;
    readonly b: string;
    readonly scope: string;
  }[];
};

/**
 * The permission an active-instance check is for: a key known when the SQL is
 * generated, or the SQL of one read at run time. Without one, a suspended
 * instance keeps nothing.
 */
export type CheckedPermission =
  | { readonly key: string }
  | { readonly sql: string };

export function parseMembershipsFlag(
  raw: string | undefined,
): RlsMemberships | undefined {
  if (raw === undefined || raw === "") {
    return undefined;
  }
  const colon = raw.indexOf(":");
  const table = colon === -1 ? raw : raw.slice(0, colon);
  const cols = (colon === -1 ? "" : raw.slice(colon + 1))
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");
  const tenant: RlsMembershipTable = {
    table,
    columns: { tenant: cols[0] ?? "tenant_id" },
    user: cols[1] ?? "user_id",
    role: cols[2] ?? "role",
    ...(cols[3] === undefined ? {} : { expiresAt: cols[3] }),
  };
  return { scopes: { tenant } };
}

/** One qualified resource, as the custom-role SQL compiles it. */
export type RlsQualifierPlan = {
  readonly resource: string;
  /** The row field a value narrows on. */
  readonly field: string;
  /** The resource's instance permission keys, sorted. */
  readonly permissions: readonly string[];
  /** `rls.qualifiers.<resource>`. */
  readonly values: RlsQualifierTable;
};
