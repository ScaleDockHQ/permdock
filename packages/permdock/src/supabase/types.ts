import type { StandardSchemaV1 } from "@standard-schema/spec";

import type { ClaimsMap } from "../core/claims-map.ts";
import type { ClientNames } from "../core/clients.ts";
import type { AuthEvent } from "../core/event-types.ts";
import type { CustomRoleSource } from "../core/interfaces.ts";
import type { Principal } from "../core/subject.ts";
import type { SupabaseActClaim } from "./claims.ts";

export type SupabasePrincipal = Principal & {
  readonly claims?: Readonly<Record<string, unknown>>;
  readonly email?: string;
  readonly phone?: string;
  readonly is_anonymous?: boolean;
};

export type SupabaseInclude = "email" | "phone" | "is_anonymous";

/**
 * A column that holds a foreign key: the value is `column` of `through`, joined
 * on `on`. A role reads its key from a roles table (`{ through: 'roles', on: {
 * role_id: 'id' }, column: 'key' }`); a membership source's user can read its
 * user id from a profile table (`{ through: 'contact_profiles', on: {
 * contact_profile_id: 'id' }, column: 'user_id' }`).
 */
export type RoleThrough = {
  /**
   * The referenced table; unqualified, it is in the schema of the table that
   * references it.
   */
  readonly through: string;
  /** One entry: the referencing column to the column of `through` it references. */
  readonly on: Readonly<Record<string, string>>;
  /** The column of `through` that holds the value: the role key, or the user id. */
  readonly column: string;
  /**
   * `blockMembershipSource({ roles: 'many' })` sets it: `through` holds every
   * member's role set, so a PowerSync stream syncs the rows of each member of
   * the caller's tenants, not only the caller's.
   */
  readonly many?: true;
};

/**
 * A role column whose values are not role keys: each value maps to a role key,
 * or to `null` for no role, and an unlisted value is no role (`{ column:
 * 'kind', map: { admin: 'owner', user: null } }`).
 */
export type RoleMap = {
  readonly column: string;
  readonly map: Readonly<Record<string, string | null>>;
};

export type SupabaseMembershipTable = {
  readonly table: string;
  readonly user: string;
  /**
   * The role key column, a reference to a roles table that holds the key, or
   * several of them: the row holds every non-null key.
   */
  readonly role:
    | string
    | RoleThrough
    | RoleMap
    | readonly (string | RoleThrough | RoleMap)[];
  /**
   * Per scope name, the column holding that scope's id: the table's own scope
   * and its ancestors.
   */
  readonly columns?: Readonly<Record<string, string>>;
  readonly tenant?: string;
  readonly team?: string;
  readonly id?: string;
  readonly expiresAt?: string;
  readonly disabledAt?: string;
};

/**
 * A table whose row says whether a user or a scope instance is active. A
 * missing row counts as suspended.
 */
export type SupabaseActiveRow = {
  readonly table: string;
  /** Column holding the user id or the scope instance id. */
  readonly id: string;
  /** Nullable timestamp column; a row with a value is suspended. */
  readonly disabledAt?: string;
  /** Status column; only a row whose value is in `active` counts as active. */
  readonly status?: string;
  readonly active?: readonly string[];
};

/**
 * A scope's active-row table, with the permissions its suspended instances
 * keep.
 */
export type SupabaseSuspendedScope = SupabaseActiveRow & {
  /**
   * Permissions (references or keys) members of a suspended instance, and of
   * every instance nested in it, still hold; such a membership carries them as
   * `keep`.
   */
  readonly keep?: readonly (string | { readonly key: string })[];
};

export type SupabaseSuspendedMembership = {
  readonly keep?: readonly (string | { readonly key: string })[];
};

export type SupabaseSuspension = {
  /** A suspended user holds no role and no membership. */
  readonly users?: SupabaseActiveRow;
  /**
   * Per scope name: a suspended instance voids its memberships and every
   * membership nested under it, except for `keep`.
   */
  readonly scopes?: Readonly<Record<string, SupabaseSuspendedScope>>;
  readonly memberships?: SupabaseSuspendedMembership;
};

type SupabaseMemberships = {
  /** The membership table of each named scope. */
  readonly scopes?: Readonly<Record<string, SupabaseMembershipTable>>;
  readonly tenant?: SupabaseMembershipTable;
  readonly team?: SupabaseMembershipTable;
  readonly resource?: Readonly<Record<string, SupabaseMembershipTable>>;
};

export type AuthorizeSqlOptions = {
  /**
   * Postgres schema of `authorize`, `user_roles`, `role_permissions` and
   * `app_permission`. Default `permdock`.
   */
  readonly schema?: string;
  /**
   * `database` (default) reads the tables on every call; `jwt` reads the
   * hook-injected claims.
   */
  readonly authorize?: "database" | "jwt";
  /**
   * The policy's first scope, which `requested_tenant` is an instance of.
   * Default `tenant`.
   */
  readonly scope?: string;
  /**
   * Membership table for tenant requests in `database` mode; without one they
   * deny.
   */
  readonly tenant?: boolean | SupabaseMembershipTable;
  /**
   * Tenant requests also answer from custom roles, through the
   * `permdock_custom_keys` function `permdock generate --only rls with
   * rls.customRoles` emits: the `custom_role_*` tables in `database` mode, the
   * `memberships[].grants` claim in `jwt` mode. `declared` role names never
   * resolve as custom.
   */
  readonly customRoles?: {
    readonly declared: readonly string[];
    /** Stored allows may carry a level (`custom_role_permissions.level`). */
    readonly levels?: true;
  };
  /**
   * A suspended user, or a suspended instance of `scope` for a tenant request,
   * answers `false`.
   */
  readonly suspension?: SupabaseSuspension;
};

/** A permission reference; the RLS generator reads only its `key`. */
export type SupabasePermissionRef = { readonly key: string };

/**
 * Private Realtime channels: topic patterns such as `org:{organization}:chat`,
 * with one `{<scope>}` segment that holds a scope instance id.
 */
export type SupabaseRealtime = {
  readonly topics: Readonly<
    Record<
      string,
      {
        /** Receive broadcast and presence: `select` on `realtime.messages`. */
        readonly read: SupabasePermissionRef;
        /** Send broadcast and track presence: `insert`. */
        readonly write?: SupabasePermissionRef;
      }
    >
  >;
};

/**
 * Storage buckets whose object paths hold a scope instance id in folder
 * `folder` (default 1).
 */
export type SupabaseStorage = {
  readonly buckets: Readonly<
    Record<
      string,
      {
        readonly scope: string;
        readonly folder?: number;
        readonly read?: SupabasePermissionRef;
        readonly write?: SupabasePermissionRef;
        readonly delete?: SupabasePermissionRef;
      }
    >
  >;
};

export type SupabaseRlsOptions = {
  readonly roleClaim?: string;
  readonly tenantClaim?: string;
  /**
   * Postgres type of tenant columns; the tenant claim is cast to it. `rls
   * generate` defaults to `uuid`.
   */
  readonly tenantType?: string;
  readonly memberships?: SupabaseMembershipTable | SupabaseMemberships;
  readonly suspension?: SupabaseSuspension;
  readonly realtime?: SupabaseRealtime;
  readonly storage?: SupabaseStorage;
};

/**
 * A membership table as `permdock.config.ts` names it: scope columns in
 * `columns`.
 */
export type SupabaseRlsMembershipTable = Omit<
  SupabaseMembershipTable,
  "tenant" | "team"
>;

export type SupabaseRlsConfig = {
  readonly dialect: "supabase";
  readonly roleClaim: string;
  readonly tenantClaim: string;
  /** `tenantType` as the type of the first scope, under its `tenant` alias. */
  readonly scopeTypes?: Readonly<Record<string, string>>;
  readonly memberships?: {
    readonly scopes?: Readonly<Record<string, SupabaseRlsMembershipTable>>;
    readonly resource?: Readonly<Record<string, SupabaseRlsMembershipTable>>;
  };
  readonly suspension?: SupabaseSuspension;
  readonly realtime?: SupabaseRealtime;
  readonly storage?: SupabaseStorage;
};

/**
 * The structural shape `subjectFromSupabaseSession` reads: a discriminant and
 * the verified JWT claims. Matches any session object of that shape without
 * importing its library.
 */
export type SupabaseSessionLike = {
  readonly kind: string;
  readonly claims?: unknown;
};

export type SupabaseSubjectOptions = {
  /**
   * Where the token carries roles (default `user_role`), the active tenant
   * (default `tenant_id`), memberships (default `memberships`) and plan names
   * per tenant id (no default; the active tenant's entry becomes
   * `principal.plans`). A name is read at the top level, then in
   * `app_metadata`.
   */
  readonly claims?: Pick<
    ClaimsMap,
    "roles" | "tenant" | "memberships" | "plans"
  >;
  readonly schema?: StandardSchemaV1;
  readonly include?: readonly SupabaseInclude[];
  readonly declared?: readonly string[];
  /**
   * The custom-role source the factory reads. An undeclared global role stays
   * on the principal, so a platform custom role is not dropped before
   * `claimsFirst` rereads it.
   */
  readonly customRoles?: CustomRoleSource;
  /**
   * Names for OAuth client ids: an `oauth-client` actor gets `client` set to
   * the name of its id, which a policy delegation matches with `to: { kind:
   * 'oauth-client', client }`.
   */
  readonly clients?: ClientNames;
  /**
   * `'deny'` maps a token with `is_anonymous: true` (`signInAnonymously()`) to
   * the anonymous subject, as `rls.anonymousSignIns: 'deny'` does in RLS.
   */
  readonly anonymousSignIns?: "deny";
  /**
   * `true` once the caller checked the session against the Auth server for this
   * request (`auth.getUser()` or an equivalent session check): a token with a
   * `session_id` gets `subject.liveSession`, which `{ subject: { session: {
   * live: true } } }` requires. Never read from claims.
   */
  readonly liveSession?: boolean;
  /**
   * Audit hook: `membership-dropped` for a `memberships` entry that could not
   * be read, `invalid-chain` for a malformed `act`.
   */
  readonly onAuth?: (event: AuthEvent) => void;
};

/**
 * Who acts for the user. `oauth-client`: a third-party app or an agent chain
 * (`client_id`, or an `act` without `kind`). `support`: a support session
 * (`act.kind: "support"` with `session_id`). `impersonation`: an admin acting
 * as the user (`act.kind: "impersonation"`). `agent`: an agent run
 * better-supabase's `agentClaims` minted (`act.kind: "agent"`), with the
 * `tools` it may call. `chain` is a copy of the token's `act` claim when it has
 * one.
 */
export type SupabaseActor =
  | {
      readonly id: string;
      readonly kind: "oauth-client";
      readonly chain?: SupabaseActClaim;
    }
  | {
      readonly id: string;
      readonly kind: "support";
      readonly sessionId: string;
      readonly readOnly: boolean;
      readonly reason?: string;
      readonly sessionKind?: string;
      readonly tenantId?: string;
      readonly grantRef?: string;
      readonly chain: SupabaseActClaim;
    }
  | {
      readonly id: string;
      readonly kind: "impersonation";
      readonly reason?: string;
      readonly chain: SupabaseActClaim;
    }
  | {
      readonly id: string;
      readonly kind: "agent";
      /**
       * `act.tools`: the tools the run may call, `[]` when the token names
       * none.
       */
      readonly tools: readonly string[];
      /**
       * `act.read_only`, default `true`: only `read_only: false` lets an agent
       * write.
       */
      readonly readOnly: boolean;
      readonly chain: SupabaseActClaim;
    };

/** `actorOf` output: `{ ok: false }` must deny. */
export type SupabaseActorResult =
  | { readonly ok: true; readonly actor?: SupabaseActor }
  | { readonly ok: false; readonly reason: "invalid-chain" };

export type SupabaseDelegation = { readonly scopes: readonly string[] };
