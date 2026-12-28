import type { Condition } from "../conditions/ast.ts";
import type { AppData } from "./app-data.ts";
import type {
  ApprovalPolicies,
  LoadedApprovalPolicies,
} from "./approval-policies.ts";
import type {
  AccessCheck,
  CheckOptions,
  GrantedKeySets,
  GrantedKeySetsOptions,
} from "./check.ts";
import type { PermissionCheck } from "./checks.ts";
import type { Decision, ExplainedDecision } from "./decision.ts";
import type {
  AuthEvent,
  DecisionEvent,
  DecisionToolCall,
} from "./event-types.ts";
import type {
  GrantedPermissionSets,
  GrantedPermissionSetsOptions,
  GrantedPermissionsOptions,
} from "./granted-permissions.ts";
import type { HostedPolicies } from "./hosted.ts";
import type { InstanceCache } from "./instance-cache.ts";
import type { InstanceEnv } from "./instance-env.ts";
import type {
  DecisionSink,
  EntitlementSource,
  Intent,
  MembershipSource,
  RelationSource,
  CustomRoleSource,
  CustomRoleSourceFactory,
  SettingsSource,
  SourceMemo,
  TokenSigner,
} from "./interfaces.ts";
import type { Limits } from "./limits.ts";
import type {
  PermittedIdsOptions,
  PermittedScopeIdsOptions,
} from "./may-use.ts";
import type { MembershipFilter } from "./membership-filter.ts";
import type { OpenUnion } from "./open-union.ts";
import type { AdapterId } from "./open-union.ts";
import type { Operation } from "./operations.ts";
import type { Permission, ResourceNode, RowOf } from "./permission-types.ts";
import type { Policy, PolicyVocabulary } from "./policy-types.ts";
import type { PrincipalSource } from "./principal-source.ts";
import type { QualifierSource } from "./qualifiers.ts";
import type { PolicyScopesInput, Scope, ScopeNames } from "./scopes.ts";
import type { Snapshot, SnapshotTenants } from "./snapshot-types.ts";
import type {
  Actor,
  CustomRole,
  Delegation,
  Membership,
  Principal,
  Subject,
} from "./subject.ts";
import type { TenantAuthenticationRules } from "./tenant-authentication.ts";
import type { Instant } from "./time.ts";
import type { Boundary } from "./validation.ts";
import type { PlanTree, Role, RoleTree } from "./vocabulary.ts";

import { withApp } from "./app.ts";
import { cachedInstance } from "./cached-instance.ts";
import { compact } from "./compact.ts";
import { indexCustomRoles } from "./custom-roles.ts";
import { buildInstance } from "./instance.ts";
import { asMembershipSource } from "./memberships.ts";
import { loadQualifiers } from "./qualifiers.ts";
import { resolveSubject } from "./resolve-subject.ts";
import {
  assignableNamesFor,
  customRolesFor,
  roleSourceFor,
} from "./role-loading.ts";
import { scopeList } from "./scopes.ts";
import { parseSnapshot } from "./snapshot.ts";
import { sourceMemo } from "./source-memo.ts";
import {
  customRoleOwnersOf,
  heldRoleNamesByOwner,
  tenantsOf,
} from "./tenancy.ts";
import { loadTenantAuthentication } from "./tenant-authentication.ts";
import { isThenable } from "./thenable.ts";

/**
 * Rows the server loaded for `decideIds`: by id, or a list carrying the
 * resource id field.
 */
export type LoadedRows = ReadonlyMap<string, unknown> | readonly unknown[];

export type DecideIdsOptions = Omit<DecideOptions, "trusted" | "boundary"> & {
  /** Loads the rows for `ids`; ids it leaves out are denied with `validation`. */
  readonly data: (ids: readonly string[]) => LoadedRows | Promise<LoadedRows>;
};

export type DecideOptions = {
  /**
   * `true` skips schema validation for a row the server loaded itself.
   * Otherwise `data` is validated against the resource schema first (`validate:
   * 'boundary'`), and a failure denies with reason `validation`.
   */
  readonly trusted?: boolean;
  /**
   * Where untrusted data came from, reported on validation errors. Defaults to
   * `'manual'`.
   */
  readonly boundary?: Boundary;
  /**
   * Decision clock, for expiries and limits; a `Temporal.Instant` fits.
   * Defaults to the current time.
   */
  readonly now?: Instant;
  /**
   * The call that produced the decision, reported on the decision event.
   * Defaults to `'decide'`.
   */
  readonly call?: DecisionEvent["call"];
  /** The adapter that made the call, reported on the decision event. */
  readonly adapter?: AdapterId;
  /**
   * The model id the decision is about or that drove the call
   * (`'openai/gpt-5'`), reported on the decision event. Never read when
   * deciding.
   */
  readonly model?: string;
  /**
   * `true` when the call comes from a run that has read content from outside
   * the application: a web page, an email, a file a third party wrote. An
   * `ApprovalPolicy` with `untrusted: true` then applies, and the decision
   * event records it. The application sets it; PermDock inspects no prompts.
   */
  readonly untrusted?: boolean;
  /**
   * Per-call unauthorized handler for `assert`; runs before instance and policy
   * handlers.
   */
  readonly onDenied?: (decision: Decision) => never | void;
  /** The field being read or written; only grants whose `fields` cover it match. */
  readonly field?: string;
  /**
   * `true` attaches a `trace` to the decision: the grants evaluated, matched
   * and skipped. Off by default and free when off.
   */
  readonly explain?: boolean;
  /**
   * A declared scope name: only memberships of that scope answer the check.
   * Naming the first scope keeps nested memberships out of a tenant-level guard
   * on a collection action. Global roles still apply; resource roles and
   * memberships of other scopes are skipped with reason `scope`.
   */
  readonly scope?: string;
  /**
   * The operation the call decides, for `ApprovalPolicySource` entries that
   * match on `meta.risk` and `meta.effects`. Surfaces that decide an operation
   * (agent tools, workflow steps, `protect(operation)`) pass it. An
   * `approval-required` token binds its `name`, so an approval for one
   * operation never resumes another on the same permission, row and arguments.
   */
  readonly operation?: Pick<Operation, "name" | "meta">;
  /**
   * The ids of the tool call the decision belongs to, copied to the decision
   * event as `toolCall`. Agent adapters pass them. Never read when deciding.
   */
  readonly toolCall?: DecisionToolCall;
  /**
   * The arguments of the call being decided, such as a tool call's input. An
   * `approval-required` token binds their digest, so an approval covers this
   * call and no call with other arguments. Agent and MCP adapters pass the tool
   * arguments. Never read when deciding.
   */
  readonly args?: unknown;
  /**
   * The `approvalFingerprint` of the exact operation the call runs. An
   * `approval-required` token binds it, the request records it, and resuming
   * under another fingerprint denies with `approval-fingerprint-mismatch`.
   * Never read when deciding.
   */
  readonly fingerprint?: string;
  /**
   * The application's own data for the decision event (a request id, a route).
   * Plain JSON; a value that is not is dropped. Never read when deciding.
   */
  readonly x?: AppData;
};

export type SimulateOptions = {
  /**
   * Decision clock for the whole batch: grant validity, membership expiry and
   * limits are read as of this instant. Defaults to the current time.
   */
  readonly now?: Instant;
};

export type RowPair<T> = { readonly current: T; readonly next: T };

/**
 * The `data` a check of `P` takes: any part of its row, or a `{ current, next
 * }` pair of them for an update. `RowOf` is `unknown` for an untyped
 * permission, so any value passes.
 */
export type RowData<P> =
  | Partial<RowOf<P>>
  | RowPair<Partial<RowOf<P>>>
  | null
  | undefined;

/**
 * `data` the type system knows nothing about (`unknown`, `any`), such as a
 * request body. The check parses it against the resource schema at run time; a
 * value of a known type that does not fit the row is a type error.
 */
export type UncheckedData<D> = D & (unknown extends D ? unknown : never);

export type WhereOptions = {
  /**
   * Compile for this tenant's memberships instead of the active tenant's. The
   * result's `subject` carries it as its active tenant, so `toWhere` compiles
   * `memberOf` for it.
   */
  readonly tenant?: string;
};

export type WhereResult = {
  readonly condition:
    | Condition
    | { readonly op: "or"; readonly conditions: readonly [] };
  readonly partial: boolean;
  /**
   * The subject `where()` was built for. `toWhere` reads its memberships for
   * `memberOf` when no `subject` option is passed. Not enumerable, so it never
   * serialises with the result.
   */
  readonly subject?: Subject;
  /** The policy's scopes, for `memberOf`; not enumerable either. */
  readonly scopes?: readonly Scope[];
  /** The policy's resource graph, for `related`; not enumerable either. */
  readonly resources?: ReadonlyMap<string, ResourceNode>;
};

export type SnapshotOptions = {
  readonly include?: readonly (
    | Permission
    | { readonly [key: string]: unknown }
  )[];
  readonly tenants?: SnapshotTenants;
  /**
   * Leaves `assignable` out of the snapshot, for a client that never offers
   * roles or custom-role permissions to hand out.
   */
  readonly omitAssignable?: boolean;
  /**
   * Leaves the grants of declared roles to `clientBundle(policy)`: the snapshot
   * lists which role and membership each stands for, and the client resolves
   * them from the bundle it holds. A group that differs from the bundle stays
   * inline. Without the bundle on the client those roles grant nothing.
   */
  readonly omitStatic?: boolean;
  /**
   * The most grants one tenant may carry. A tenant over it keeps none and is
   * listed in `truncated`; the client denies a check there, so it asks the
   * server.
   */
  readonly maxGrantsPerTenant?: number;
  readonly signer?: TokenSigner;
  readonly audience?: string | readonly string[];
};

/**
 * `N` is the scope names `within` accepts: the declared names and the `tenant`
 * / `team` aliases, or `string` for a policy that declares none.
 */
export type PermDock<
  V extends PolicyVocabulary = PolicyVocabulary,
  N extends string = string,
> = {
  readonly can: {
    <P extends Permission<string, unknown, "instance">>(
      permission: P,
      data: RowData<P>,
      options?: DecideOptions,
    ): boolean;
    (
      permission: Permission<string, unknown, "collection">,
      data?: unknown,
      options?: DecideOptions,
    ): boolean;
    /**
     * Data of no known type (`unknown`, `any`), such as a request body. It is
     * parsed against the resource schema at run time.
     */
    <D>(
      permission: Permission,
      data: UncheckedData<D>,
      options?: DecideOptions,
    ): boolean;
    /**
     * A permission held as `Permission` at run time (from a list, a catalog or
     * `findPermission`), whose kind the type does not say: pass `data`, or
     * `undefined` for a check without a row.
     */
    <P extends Permission>(
      permission: P,
      data: RowData<P>,
      options?: DecideOptions,
    ): boolean;
  };
  readonly decide: {
    <P extends Permission<string, unknown, "instance">>(
      permission: P,
      data: RowData<P>,
      options?: DecideOptions,
    ): Decision;
    (
      permission: Permission<string, unknown, "collection">,
      data?: unknown,
      options?: DecideOptions,
    ): Decision;
    /**
     * Data of no known type (`unknown`, `any`), such as a request body. It is
     * parsed against the resource schema at run time.
     */
    <D>(
      permission: Permission,
      data: UncheckedData<D>,
      options?: DecideOptions,
    ): Decision;
    /**
     * A permission held as `Permission` at run time (from a list, a catalog or
     * `findPermission`), whose kind the type does not say: pass `data`, or
     * `undefined` for a check without a row.
     */
    <P extends Permission>(
      permission: P,
      data: RowData<P>,
      options?: DecideOptions,
    ): Decision;
  };
  /**
   * `can` for every check, on one instance: `true` only when each is granted,
   * and `false` for an empty list. A check is a permission, or a `[permission,
   * row]` pair. It stops at the first check that is not granted.
   */
  readonly canAll: (
    checks: readonly PermissionCheck[],
    options?: DecideOptions,
  ) => boolean;
  /**
   * `decide` for every check, in check order; a check is a permission or a
   * `[permission, row]` pair.
   */
  readonly decideAll: (
    checks: readonly PermissionCheck[],
    options?: DecideOptions,
  ) => readonly Decision[];
  /**
   * `decide` for each row, in row order. Each row is its own call: a limit is
   * consumed once per granted row, so rows past the cap are denied with
   * `limit`, and each `approval-required` row carries its own token.
   */
  readonly decideEach: {
    <D>(
      permission: Permission,
      rows: readonly UncheckedData<D>[],
      options?: DecideOptions,
    ): readonly Decision[];
    <P extends Permission>(
      permission: P,
      rows: readonly RowData<P>[],
      options?: DecideOptions,
    ): readonly Decision[];
  };
  /**
   * `decide` for each id, in id order, on rows the server loads itself:
   * `options.data(ids)` answers a map from id to row, or the rows with their
   * resource id field. Each row is trusted (no schema check) and decided in the
   * tenant its own root scope field names, as `permdock.tenant(<that value>)`
   * would, so one call can span tenants. An id with no loaded row, a loader
   * that throws and a row of another resource are denied with `validation`. A
   * snapshot instance denies every id with `unsupported`.
   */
  readonly decideIds: (
    permission: Permission,
    ids: readonly string[],
    options: DecideIdsOptions,
  ) => Promise<readonly Decision[]>;
  /**
   * What `permission` on `row` decides for the principal `principalId`, loaded
   * from `principals` in this instance's active tenant with no actor and no
   * delegation. It grants this instance nothing, shares none of its caches and
   * never consumes a limit. Denied with `anonymous` when there is no
   * `principals`, no such principal or the source throws, and with
   * `tenant-mismatch` when the principal is outside the active tenant.
   */
  readonly decideFor: (
    principalId: string,
    permission: Permission,
    row?: unknown,
  ) => Promise<Decision>;
  readonly assert: {
    <P extends Permission<string, unknown, "instance">>(
      permission: P,
      data: RowData<P>,
      options?: DecideOptions,
    ): Extract<Decision, { readonly outcome: "granted" }>;
    (
      permission: Permission<string, unknown, "collection">,
      data?: unknown,
      options?: DecideOptions,
    ): Extract<Decision, { readonly outcome: "granted" }>;
    /**
     * Data of no known type (`unknown`, `any`), such as a request body. It is
     * parsed against the resource schema at run time.
     */
    <D>(
      permission: Permission,
      data: UncheckedData<D>,
      options?: DecideOptions,
    ): Extract<Decision, { readonly outcome: "granted" }>;
    /**
     * A permission held as `Permission` at run time (from a list, a catalog or
     * `findPermission`), whose kind the type does not say: pass `data`, or
     * `undefined` for a check without a row.
     */
    <P extends Permission>(
      permission: P,
      data: RowData<P>,
      options?: DecideOptions,
    ): Extract<Decision, { readonly outcome: "granted" }>;
  };
  /**
   * `decide` with `explain: true`: the same decision, with a `trace` that names
   * the grants evaluated, the allows and denies that matched (so a `denied`
   * says which deny won) and the grants passed over. Local computation only;
   * the trace never reaches a `DecisionSink`.
   */
  readonly explain: {
    <P extends Permission<string, unknown, "instance">>(
      permission: P,
      data: RowData<P>,
      options?: Omit<DecideOptions, "explain">,
    ): ExplainedDecision;
    (
      permission: Permission<string, unknown, "collection">,
      data?: unknown,
      options?: Omit<DecideOptions, "explain">,
    ): ExplainedDecision;
    <D>(
      permission: Permission,
      data: UncheckedData<D>,
      options?: Omit<DecideOptions, "explain">,
    ): ExplainedDecision;
    <P extends Permission>(
      permission: P,
      data: RowData<P>,
      options?: Omit<DecideOptions, "explain">,
    ): ExplainedDecision;
  };
  /**
   * `decide` in the tenant `options.tenant` names (the active one by default),
   * answered with its `AccessOutcome` classified by membership: `no-tenant` for
   * a tenant permission checked with no tenant, `no-membership` for a tenant
   * the subject is not a member of (per the policy's `memberVia`), `denied` for
   * a member without the grant. A permission only global roles allow, or one
   * the policy's `selfData` covers, is checked without a tenant, and `selfData`
   * supplies its row when `data` is absent. Never throws.
   */
  readonly check: {
    <P extends Permission>(
      permission: P,
      options?: CheckOptions<RowData<P>>,
    ): AccessCheck;
    <D>(
      permission: Permission,
      options: CheckOptions<UncheckedData<D>>,
    ): AccessCheck;
  };
  readonly filter: <T>(
    permission: Permission<string, NoInfer<T>, "instance">,
    rows: readonly T[],
    options?: DecideOptions,
  ) => T[];
  readonly pick: <T>(
    permission: Permission<string, NoInfer<T>, "instance">,
    row: T,
    options?: DecideOptions,
  ) => Partial<T>;
  /**
   * The condition under which the subject holds `permission`, for the active
   * tenant or the one in `options`, ready for an ORM adapter's `toWhere`. A
   * tenant the subject does not hold compiles to no row.
   */
  readonly where: (
    permission: Permission,
    options?: WhereOptions,
  ) => WhereResult;
  readonly actions: (
    resource: Permission | { readonly [key: string]: unknown },
    data: unknown,
    options?: DecideOptions,
  ) => Permission[];
  readonly simulate: {
    (
      checks: readonly (readonly [Permission, unknown?])[],
      options?: SimulateOptions,
    ): Decision[];
    (preview: {
      readonly roles?: readonly (string | Role)[];
      readonly memberships?: readonly Membership[];
      readonly tenant?: string;
    }): PermDock<V, N>;
  };
  readonly snapshot: {
    (options?: SnapshotOptions & { readonly signer?: undefined }): Snapshot;
    (
      options: SnapshotOptions & { readonly signer: TokenSigner },
    ): Promise<string>;
    (options?: SnapshotOptions): Snapshot | Promise<string>;
  };
  readonly on: (
    event: "decision" | "denied" | "approval" | "auth" | "error",
    handler: (payload: unknown) => void,
  ) => () => void;
  readonly tenant: (id: string) => PermDock<V, N>;
  /** `within` for the second scope. */
  readonly team: (id: string) => PermDock<V, N>;
  /**
   * The instance with one instance of a declared non-root scope selected,
   * inside the active tenant: only memberships inside it answer, and a check
   * without a row (a page guard) is answered by a membership of that scope.
   * Ancestors come from the memberships the subject holds, never from the
   * arguments. A scope the policy does not declare, the root scope and a
   * managing scope select nothing. A method, so a `PermDock<V, 'a'>` is a
   * `PermDock<V>`.
   */
  // oxlint-disable-next-line typescript/method-signature-style -- bivariant in N
  within(scope: N, id: string): PermDock<V, N>;
  /**
   * The subject's memberships, narrowed by `via` (an open `MembershipVia`, so
   * `"staff"` matches) and by `scope`.
   */
  readonly memberships: (filter?: MembershipFilter) => readonly Membership[];
  readonly tenants: () => readonly string[];
  /**
   * Roles held in a tenant (the active one by default), or only on the
   * memberships of one `scope` (and instance `id`). Ordered by rank: a role
   * comes before the roles its `assigns` lists.
   */
  readonly heldRoles: (options?: {
    readonly tenant?: string;
    readonly scope?: string;
    readonly id?: string;
  }) => readonly Role[];
  /**
   * Every permission a type-level check grants in a tenant (the active one by
   * default), optionally on one `scope` instance: a listing to render with in
   * one pass over the snapshot's grants, never a decision. A snapshot-built
   * instance lists nothing.
   */
  readonly grantedPermissions: (
    options?: GrantedPermissionsOptions,
  ) => readonly Permission[];
  /**
   * `grantedPermissions()` for several tenants (every tenant of the subject by
   * default) in one answer, with each distinct list stored once: a listing for
   * a client that switches tenants, never a decision. A snapshot-built instance
   * lists nothing.
   */
  readonly grantedPermissionSets: (
    options?: GrantedPermissionSetsOptions,
  ) => GrantedPermissionSets;
  /**
   * The keys `check()` grants without a row in each tenant (every tenant of the
   * subject by default) and without a tenant, each distinct list stored once:
   * plain JSON for client code that reads it with `permdock/keys`, never a
   * decision. A snapshot-built instance lists nothing.
   */
  readonly grantedKeySets: (options?: GrantedKeySetsOptions) => GrantedKeySets;
  /**
   * The distinct `meta.audience` values of the roles held in the active tenant,
   * in rank order.
   */
  readonly audiences: () => readonly string[];
  /**
   * The roles the subject may hand out in a tenant (the active one by default),
   * or with `scope: 'global'` the global roles it may hand out. A snapshot
   * answers only the tenant form.
   */
  readonly assignableRoles: (options?: {
    readonly tenant?: string;
    readonly scope?: OpenUnion<"global">;
  }) => readonly Role[];
  /**
   * The custom-role ceiling the subject may hand out: in a tenant (empty
   * without one), at a managing scope (`scope` plus `tenant`), or with `scope:
   * 'global'` for platform custom roles, the allows of assignable global roles
   * the subject holds. A snapshot answers only the tenant form.
   */
  readonly assignablePermissions: (options?: {
    readonly tenant?: string;
    readonly scope?: OpenUnion<"global">;
  }) => readonly Permission[];
  /**
   * The levels of `permission` (`resource(…, { levels })`) the subject may hand
   * out in a custom role: those it holds, or every level with
   * `meta.manageRoles`. Empty when the permission is not assignable.
   */
  readonly assignableLevels: (
    permission: Permission,
    options?: {
      readonly tenant?: string;
      readonly scope?: OpenUnion<"global">;
    },
  ) => readonly string[];
  /**
   * Whether `permission` could be granted to the subject for some row, within
   * its delegation. A listing hint for tools and skills, never a decision.
   */
  readonly mayUse: (permission: Permission) => boolean;
  /**
   * The instances of `scope` in which the subject holds `permission`, the
   * in-process mirror of the SQL `permitted_<scope>_ids_by_permission`. A
   * listing, never a decision: a row's own check still runs `can`.
   */
  readonly permittedIds: (
    permission: Permission,
    scope: string,
    options?: PermittedIdsOptions,
  ) => readonly string[];
  /**
   * The instances of the scope `permission` is held at, within a tenant (the
   * active one by default), in which the subject holds it: `permittedIds` for
   * the permission's own scope, the in-process mirror of the SQL
   * `permitted_<scope>_id_array`. A listing, never a decision.
   */
  readonly permittedScopeIds: (
    permission: Permission,
    options?: PermittedScopeIdsOptions,
  ) => readonly string[];
  /**
   * `mayUse` for each of `permissions`, in order, from one snapshot read:
   * answers a tool listing of any length with one pass.
   */
  readonly mayUseMany: (
    permissions: readonly Permission[],
  ) => readonly boolean[];
  /**
   * The ids, in the order given and each once, that name an instance of the
   * permission's scope on which the subject holds it, without loading rows. A
   * resource whose id is not a scope instance keeps nothing: use `filter` or
   * `decideEach` with its rows. A listing, never a decision.
   */
  readonly filterIds: (
    permission: Permission,
    ids: readonly string[],
  ) => readonly string[];
  /**
   * Loads the relation facts `permission` needs for `rows` into this instance's
   * cache, so `can`, `decide` and `filter` answer synchronously over an async
   * `RelationSource`. It never grants; a failed load leaves the checks denied
   * with `relation-unavailable`.
   */
  readonly prefetchRelations: (
    permission: Permission,
    rows: readonly unknown[],
  ) => Promise<void>;
  readonly roles: V["roles"] extends RoleTree ? V["roles"] : RoleTree;
  readonly plans: V["plans"] extends PlanTree ? V["plans"] : PlanTree;
  readonly permissions: V["permissions"] extends Policy["permissions"]
    ? V["permissions"]
    : Policy["permissions"];
  readonly subject: Subject;
  /**
   * The same subject, tenant, team, actor, delegation, sink and limits with
   * other sources: `customRoles`, `approvalPolicies` or `relations`. The
   * sources it names are read again for the subject's tenants, with this
   * instance's `SourceMemo` as `context.memo`, so a read this instance already
   * made under the same memo key is answered from it; the others keep what this
   * instance loaded. Always a promise, since the sources it names may answer
   * asynchronously.
   */
  readonly derive: (options: DeriveOptions) => Promise<PermDock<V, N>>;
};

/**
 * What `permdock.derive` may replace: the sources read after the subject is
 * resolved.
 */
export type DeriveOptions = Pick<
  PermDockOptions,
  "customRoles" | "approvalPolicies" | "relations" | "principals"
>;

export type PermDockOptions = {
  readonly tenant?: string;
  /**
   * Passed to the membership and version sources as `context.signal`, so a read
   * the caller no longer waits for can stop. An aborted read rejects, and the
   * instance treats it like any other failed read.
   */
  readonly signal?: AbortSignal;
  /** One source, or several composed with `composeMemberships`. */
  readonly memberships?: MembershipSource | readonly MembershipSource[];
  /**
   * `'read'` lets `claimsFirst(source, { versions })` judge the token from the
   * shared version cache, at most its `maxStaleMs` stale; `'write'` (the
   * default) reads the version live. Pick `'read'` for rendering and `GET`
   * handlers, never for a mutation.
   */
  readonly intent?: Intent;
  /**
   * The principal's authorization version this request already read, such as
   * `bsb.bootstrap()`'s `authz_ver`: the memberships source's `version` is not
   * called. Anything but a non-negative integer is ignored.
   */
  readonly version?: {
    readonly known: number;
    /**
     * The custom-role version of `tenant` this request already read; the
     * memberships source's `customRolesVersion` is not called.
     */
    readonly customRoles?: number;
  };
  readonly customRoles?: CustomRoleSource | CustomRoleSourceFactory;
  /**
   * The known values of qualified resources (`resource(…, { qualifier })`),
   * such as the object types each tenant defined. A custom-role grant whose
   * `qualifier` it does not know grants nothing (`unknown-qualifier`).
   */
  readonly qualifiers?: QualifierSource;
  /**
   * Plans and seats from billing, merged into `principal.plans` for the active
   * tenant.
   */
  readonly entitlements?: EntitlementSource;
  readonly actor?: Actor;
  readonly delegation?: Delegation;
  readonly sink?: DecisionSink;
  /**
   * Grant limits, `limits(store)`; without it a grant with a `limit` denies
   * with `limit-unavailable`.
   */
  readonly limits?: Limits;
  readonly session?: string;
  readonly expiresAt?: number;
  /**
   * Hosted grants, `hostedPolicies(source)`; `current()` is read once, when the
   * instance is created.
   */
  readonly policies?: HostedPolicies;
  /**
   * The object graph for `through` and edge-table relations; without it they
   * deny with `relation-unavailable`.
   */
  readonly relations?: RelationSource;
  /**
   * Approval requirements kept as data; they add to the code's and never remove
   * one. A throw denies.
   */
  readonly approvalPolicies?: ApprovalPolicies;
  /** Other principals by id, for `decideFor`; asked with the active tenant. */
  readonly principals?: PrincipalSource;
  /**
   * Tenant settings: `decideCredential` reads them for the key's tenant (a
   * call's own `settings` wins), and every decision first checks the tenant's
   * `authentication`, read once for each tenant the subject belongs to. A throw
   * denies.
   */
  readonly settings?: SettingsSource;
  /**
   * Per-tenant setting values read by `tenant.settings.<key>` condition
   * references (such as `cap.max`). Falls back to `settings` when omitted.
   */
  readonly tenantSettings?: TenantSettingsLookup;
  /**
   * Request values an adapter's `context` hook derived on the server, merged
   * into `subject.context`; keys from `policy.context` win on a clash.
   */
  readonly context?: Readonly<Record<string, unknown>>;
  /**
   * Reuses the instance built for a subject at a known authorization version
   * across requests, until the version moves or `maxAgeMs` passes: one
   * `instanceCache()` at module scope. `getPermDockSync` ignores it.
   */
  readonly instances?: InstanceCache;
};

/**
 * Per-tenant setting values read by `tenant.settings.<key>` condition
 * references (such as `cap.max`).
 */
export type TenantSettingsLookup = {
  readonly name?: string;
  readonly settingsFor: (
    tenant: string,
  ) =>
    | Readonly<Record<string, unknown>>
    | undefined
    | Promise<Readonly<Record<string, unknown>> | undefined>;
};

export function memoryTenantSettingsSource(
  byTenant: Readonly<Record<string, Readonly<Record<string, unknown>>>>,
): TenantSettingsLookup {
  return Object.freeze({
    name: "memory",
    settingsFor(tenant: string): Readonly<Record<string, unknown>> | undefined {
      return Object.hasOwn(byTenant, tenant) ? byTenant[tenant] : undefined;
    },
  });
}

function loadTenantSettingsValues(
  source: TenantSettingsLookup | SettingsSource | undefined,
  tenantId: string | undefined,
):
  | Readonly<Record<string, unknown>>
  | undefined
  | Promise<Readonly<Record<string, unknown>> | undefined> {
  if (source === undefined || tenantId === undefined) {
    return undefined;
  }
  try {
    // SAFETY: both TenantSettingsLookup and SettingsSource return a plain record or undefined.
    const result = source.settingsFor(tenantId) as
      | Readonly<Record<string, unknown>>
      | undefined
      | Promise<Readonly<Record<string, unknown>> | undefined>;
    return isThenable(result)
      ? result.then(
          (value) => value,
          () => undefined,
        )
      : result;
  } catch {
    return undefined;
  }
}

function instantiate(
  codePolicy: Policy,
  subject: Subject,
  options: PermDockOptions,
  auth: AuthEvent[],
  memo: SourceMemo,
): PermDock | Promise<PermDock> {
  const { policy, errors } = options.policies?.apply(codePolicy) ?? {
    policy: codePolicy,
    errors: [],
  };
  const scopes = scopeList(policy.scopes);
  const tenants = tenantsOf(subject.principal, scopes);
  const roleOwners = customRoleOwnersOf(subject.principal, scopes);
  const roleSource = roleSourceFor(options.customRoles, subject, auth);
  const customRoles = customRolesFor(
    roleSource,
    roleOwners,
    auth,
    subject.principal === null ? undefined : (subject.principal.roles ?? []),
    heldRoleNamesByOwner(subject.principal, scopes),
    memo,
  );
  const assignable = assignableNamesFor(roleSource, roleOwners, auth);
  const approvals = options.approvalPolicies?.load(policy, tenants, auth);
  const tenantAuth = loadTenantAuthentication(options.settings, tenants, auth);
  const activeTenant = subject.principal?.tenant ?? tenants[0];
  const tenantSettingValues = loadTenantSettingsValues(
    options.tenantSettings ?? options.settings,
    activeTenant,
  );
  const checked = (
    loaded: readonly CustomRole[] | Promise<readonly CustomRole[]>,
  ): readonly CustomRole[] | Promise<readonly CustomRole[]> =>
    isThenable(loaded)
      ? loaded.then((roles) =>
          loadQualifiers(policy, roles, options.qualifiers, auth),
        )
      : loadQualifiers(policy, loaded, options.qualifiers, auth);
  const build = (
    roles: readonly CustomRole[],
    names: ReadonlyMap<string, readonly string[]> | undefined,
    approvalPolicies: LoadedApprovalPolicies | undefined,
    tenantAuthentication: TenantAuthenticationRules | undefined,
    loadedSettings: Readonly<Record<string, unknown>> | undefined,
  ): PermDock => {
    const customLookup = indexCustomRoles(policy, roles);
    for (const entry of customLookup.unknownLevels) {
      auth.push({
        reason: "schema",
        source: "customRoles",
        cause: `unknown-level: ${entry.role} grants ${entry.permission} at '${entry.level}', which its resource does not declare`,
      });
    }
    for (const entry of customLookup.unknownQualifiers) {
      auth.push({
        reason: "schema",
        source: "customRoles",
        cause: `unknown-qualifier: ${entry.role} grants ${entry.permission} for '${entry.qualifier}', which is not a known qualifier`,
      });
    }
    const resolvedSubject: Subject =
      loadedSettings === undefined
        ? subject
        : { ...subject, tenantSettings: loadedSettings };
    return buildInstance(
      policy,
      resolvedSubject,
      compact<InstanceEnv>({
        customRoles: roles,
        customLookup,
        sink: options.sink,
        limits: options.limits,
        limitCache: new Map<string, number>(),
        simulated: false,
        roleSource,
        qualifierSource: options.qualifiers,
        assignable: names,
        queuedAuth: auth,
        queuedErrors: errors,
        relations: options.relations,
        approvalPolicies,
        tenantAuthentication,
        memberships:
          options.memberships === undefined
            ? undefined
            : asMembershipSource(options.memberships),
        principals: options.principals,
        settings: options.settings,
        memo,
        targets: (principal: Principal, tenant: string | undefined) =>
          getPermDock(
            codePolicy,
            { principal, context: {} },
            compact<PermDockOptions>({
              tenant,
              intent: options.intent,
              memberships: options.memberships,
              customRoles: options.customRoles,
              qualifiers: options.qualifiers,
              entitlements: options.entitlements,
              limits: options.limits,
              policies: options.policies,
              relations: options.relations,
              approvalPolicies: options.approvalPolicies,
              settings: options.settings,
              tenantSettings: options.tenantSettings,
            }),
          ),
      }),
    );
  };
  if (
    isThenable(customRoles) ||
    isThenable(assignable) ||
    isThenable(approvals) ||
    isThenable(tenantAuth) ||
    isThenable(tenantSettingValues)
  ) {
    return Promise.all([
      checked(customRoles),
      assignable,
      approvals,
      tenantAuth,
      tenantSettingValues,
    ]).then(([roles, names, loaded, rules, loadedSettings]) =>
      build(roles, names, loaded, rules, loadedSettings),
    );
  }
  const roles = checked(customRoles);
  if (isThenable(roles)) {
    return roles.then((loaded) =>
      build(loaded, assignable, approvals, tenantAuth, tenantSettingValues),
    );
  }
  return build(roles, assignable, approvals, tenantAuth, tenantSettingValues);
}

function create<
  TUser,
  TPrincipal extends Principal,
  V extends PolicyVocabulary,
  S extends PolicyScopesInput,
>(
  policy: Policy<TUser, TPrincipal, V, S>,
  user: TUser | Subject | null,
  given: PermDockOptions,
): PermDock<V, ScopeNames<S>> | Promise<PermDock<V, ScopeNames<S>>> {
  const options = withApp(policy, given);
  const auth: AuthEvent[] = [];
  const memo = sourceMemo(options.version?.known);
  const subject = resolveSubject(policy, user, options, auth, memo);
  if (isThenable(subject)) {
    // SAFETY: instantiate builds the instance from this policy, whose vocabulary type is V.
    return subject.then((resolved) =>
      instantiate(policy, resolved, options, auth, memo),
    ) as Promise<PermDock<V, ScopeNames<S>>>;
  }
  // SAFETY: instantiate builds the instance from this policy, whose vocabulary type is V.
  return instantiate(policy, subject, options, auth, memo) as PermDock<
    V,
    ScopeNames<S>
  >;
}

/**
 * The instance for `user`, built synchronously. Every input must answer
 * synchronously: the subject mapper, `memberships`, `customRoles`,
 * `entitlements`, `approvalPolicies`, `settings` and the freshness check. One
 * that answers with a Promise throws here; use `getPermDock` for those.
 */
export function getPermDockSync<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
  S extends PolicyScopesInput = PolicyScopesInput,
>(
  policy: Policy<TUser, TPrincipal, V, S>,
  user: TUser | Subject | null,
  options: PermDockOptions = {},
): PermDock<V, ScopeNames<S>> {
  const created = create(policy, user, options);
  if (isThenable(created)) {
    // The sources already ran; keep their failure from surfacing as an unhandled rejection.
    created.then(undefined, () => undefined);
    throw new Error(
      "PermDock: getPermDockSync got a Promise from the subject mapper or a source (memberships, customRoles, entitlements, approvalPolicies, settings); use getPermDock for asynchronous inputs",
    );
  }
  return created;
}

/**
 * The instance for `user`: waits for every source, then builds it.
 * `getPermDockSync` is the synchronous twin.
 */
export function getPermDock<
  TUser,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
  S extends PolicyScopesInput = PolicyScopesInput,
>(
  policy: Policy<TUser, TPrincipal, V, S>,
  user: TUser | Subject | null,
  options: PermDockOptions = {},
): Promise<PermDock<V, ScopeNames<S>>> {
  const { instances, ...rest } = options;
  // Through `then`, so a mapper or source that throws rejects instead of throwing.
  return Promise.resolve().then(() =>
    instances === undefined
      ? create(policy, user, rest)
      : cachedInstance(policy, user, rest, instances, (cached) =>
          create(policy, user, cached),
        ),
  );
}

export { fromSnapshot } from "./from-snapshot.ts";
export { parseSnapshot };
