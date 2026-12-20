import type { ConditionRef } from "../conditions/ast.ts";
import type { WhereShorthand, Condition } from "../conditions/index.ts";
import type { AppData, MetaValue, AppDataSchema } from "./app-data.ts";
import type {
  ApprovalPolicy,
  LoadedApprovalPolicy,
} from "./approval-policies.ts";
import type { Approver, ApproverInput } from "./approvers.ts";
import type { POLICY_SCOPES } from "./brands.ts";
import type { AppObligation } from "./decision.ts";
import type {
  GranteeInput,
  Grantee,
  ActorGrantee,
  RelationGrantee,
} from "./grantee.ts";
import type { DecisionProvider } from "./interfaces.ts";
import type { ActorKind, MembershipVia } from "./open-union.ts";
import type {
  Permission,
  PermissionKind,
  PermissionTree,
  ResourceNode,
} from "./permission-types.ts";
import type { POLICY_X } from "./policy-fingerprint.ts";
import type { ResolveIndex } from "./resolve-index.ts";
import type { Scope, PolicyScopesInput, ScopeNames } from "./scopes.ts";
import type { ClientBundle, CustomRoleRecord } from "./snapshot-types.ts";
import type { Principal, Actor, Delegation } from "./subject.ts";
import type { Instant } from "./time.ts";
import type { RoleMeta, RoleTree, PlanTree } from "./vocabulary.ts";

export type ClosureContext = {
  readonly subject: {
    readonly principal: Principal | null;
    readonly actor?: unknown;
    readonly delegation?: unknown;
    readonly context: Readonly<Record<string, unknown>>;
  };
  readonly actor?: unknown;
  readonly delegation?: unknown;
  readonly context: Readonly<Record<string, unknown>>;
};

export type ClosureGrantFn<T = unknown> = (
  data: T,
  ctx: ClosureContext,
) => boolean;

/** Who else may approve once a request has waited `after`. */
export type ApprovalEscalation = {
  /** Seconds from the request's creation. */
  readonly after: number;
  readonly to: Approver | readonly Approver[];
};

/** One group of approvers; `quorum` distinct approvers of `by` complete it. */
export type ApprovalStage = {
  readonly by: Approver | readonly Approver[];
  /** Absent means 1. */
  readonly quorum?: number;
  /**
   * After `after`, `to` may approve this stage as well as `by`; other stages
   * are unaffected.
   */
  readonly escalation?: ApprovalEscalation;
};

/**
 * `'any'`: `quorum` approvers from `by`. `'all'`: every stage completes, in any
 * order. `'sequential'`: stages complete in order; an approver signs only the
 * first incomplete stage. An approver signs once per request.
 */
export type ApprovalCombine = "any" | "all" | "sequential";

/**
 * `'authorize'` (the default): someone other than the request's principal
 * approves. `'confirm'`: the principal may approve their own request. Neither
 * is met by an approver acting through an agent or a delegated token.
 */
export type ApprovalMode = "confirm" | "authorize";

/**
 * What an `'authorize'` approval does when nobody else can approve: `'confirm'`
 * lets the request's principal approve it, but only while the handler's
 * `approverDirectory` lists no other eligible approver. Without a directory, or
 * when it answers `null`, the principal stays refused.
 */
export type ApprovalFallback = "confirm";

export type ApprovalRequirement = {
  /** Set when `combine` is `'any'` (the default); absent under `stages`. */
  readonly by?: Approver | readonly Approver[];
  /** Absent means `'any'`. */
  readonly combine?: ApprovalCombine;
  /** Set when `combine` is `'all'` or `'sequential'`. */
  readonly stages?: readonly ApprovalStage[];
  /** Absent means `'authorize'`. */
  readonly mode?: ApprovalMode;
  /** Absent means no fallback; see `ApprovalFallback`. */
  readonly fallback?: ApprovalFallback;
  /** `'resource-change'` binds the approval to the row's `version` field. */
  readonly staleOn?: "resource-change";
  /**
   * Relation selectors whose holders on the row never approve; see
   * `ApprovalOption`.
   */
  readonly excludes?: readonly RelationGrantee[];
  /**
   * Distinct approvers a request needs before it is approved under `by`; absent
   * means 1.
   */
  readonly quorum?: number;
  /**
   * Seconds a request stays open; the store's default when absent, and never
   * longer than it.
   */
  readonly ttl?: number;
  readonly escalation?: ApprovalEscalation;
};

export type ApprovalOption =
  | "human"
  | {
      readonly by?: ApproverInput;
      /**
       * `'all'` or `'sequential'` with `stages`; absent means `'any'` with
       * `by`.
       */
      readonly combine?: ApprovalCombine;
      readonly stages?: readonly {
        readonly by: ApproverInput;
        readonly quorum?: number;
        /** After `after` seconds, `to` may approve this stage as well as `by`. */
        readonly escalation?: {
          readonly after: number;
          readonly to: ApproverInput;
        };
      }[];
      /**
       * `'confirm'` lets the request's principal approve it; absent means
       * `'authorize'`.
       */
      readonly mode?: ApprovalMode;
      /**
       * `'confirm'` lets the request's principal approve it when no other
       * eligible approver exists; see `ApprovalFallback`.
       */
      readonly fallback?: ApprovalFallback;
      /**
       * `'resource-change'`: the approval covers the row as it was when it was
       * requested. The resource must declare `version`; once that field
       * changes, resuming denies with `stale-approval`.
       */
      readonly staleOn?: "resource-change";
      /**
       * Separation of duties on the row: `relation()` selectors (an instance
       * action, relations the resource declares) whose holders never approve
       * this request, whoever asked for it, at any stage or escalation. They
       * are read when the verdict is given, through the same `relations` source
       * as a relation approver; a missing source or a failed read refuses every
       * approver.
       */
      readonly excludes?: readonly RelationGrantee[];
      /**
       * Distinct approvers needed (an integer of at least 1); the same approver
       * counts once. Absent means 1.
       */
      readonly quorum?: number;
      /**
       * Seconds the request stays open (`1800`); caps the approval store's
       * default.
       */
      readonly ttl?: number;
      /**
       * After `after` seconds (`14_400`), `to` may approve as well as `by`, at
       * any open stage; same kinds as `by`.
       */
      readonly escalation?: {
        readonly after: number;
        readonly to: ApproverInput;
      };
    };

/**
 * A quota on a grant. `hard` (the default) denies past `count`; `soft` grants
 * with an `over-limit` obligation. `alertAt` (a fraction of `count`, above 0
 * and at most 1) adds a `near-limit` obligation once usage reaches it.
 */
export type GrantLimit = {
  readonly count: number;
  /** The window in seconds (`3600` for an hour), aligned to the epoch. */
  readonly per: number;
  /**
   * What the count belongs to, inside the principal and tenant: `'principal'`
   * (the default) counts every call of the principal together, `'actor'` each
   * actor (`subject.actor.id`) on its own and `'credential'` each API key (the
   * credential id) on its own. `'bot'` counts each verified Web Bot Auth signer
   * (the `web-bot-auth` actor's id) on its own, and `'client'` each client key
   * the server adapter puts in `context.client` from verified request facts (an
   * IP prefix the server chooses, never a header the client controls). A call
   * without the actor, credential, signer or client key the limit counts on is
   * denied with `limit-unavailable`.
   */
  readonly by?: "principal" | "actor" | "credential" | "bot" | "client";
  readonly mode?: "hard" | "soft";
  readonly alertAt?: number;
};

/** How fresh the subject's authentication must be for an elevated grant. */
export type AssuranceRequirement = {
  /** Seconds since the subject last authenticated (`assurance.authTime`). */
  readonly maxAge?: number;
  /** Authentication context class references, any of which satisfies it. */
  readonly acr?: readonly string[];
  /** Authentication methods, all of which must be present. */
  readonly amr?: readonly string[];
};

/**
 * Time-boxed role activation. A role with `activation` is never held directly:
 * a membership lists it under `eligible`, and `permdock.activate` mints the
 * elevated membership to write.
 */
export type ActivationOption = {
  /** The longest an activation may last, in seconds (`14_400`). */
  readonly maxDuration?: number;
  /** `'required'` denies an activation without a reason. */
  readonly justification?: "required" | "optional";
  /**
   * When set, `activate` returns `approval-required` before the membership can
   * be written.
   */
  readonly approval?: ApprovalOption;
  /** How fresh the activator's authentication must be. */
  readonly assurance?: AssuranceRequirement;
};

export type ActivationSpec = {
  readonly maxDuration?: number;
  readonly justification: "required" | "optional";
  readonly approval?: "human" | ApprovalRequirement;
  readonly assurance?: AssuranceRequirement;
};

/** What a break-glass grant demands before it overrides a deny. */
export type BreakGlassRequirements = {
  /** Purposes of use (`context.purpose`), any of which engages break-glass. */
  readonly purpose?: readonly string[];
  /** `true` denies unless the caller supplies `context.reason`. */
  readonly reason?: boolean;
  readonly assurance?: AssuranceRequirement;
};

export type BreakGlassOptions = {
  /** Names of the deny grants this override lifts; every other deny still wins. */
  readonly overrides?: readonly string[];
  readonly requires?: BreakGlassRequirements;
  /** The longest a break-glass session may last, in seconds. */
  readonly maxDuration?: number;
  /** Follow-ups the grant owes: each becomes an obligation on the decision. */
  readonly obligations?: readonly ("notify" | "review")[];
};

/** The normalized break-glass spec carried on a grant. */
export type BreakGlassSpec = {
  readonly overrides: readonly string[];
  readonly purpose?: readonly string[];
  readonly reason: boolean;
  readonly assurance?: AssuranceRequirement;
  readonly maxDuration?: number;
  readonly obligations: readonly ("notify" | "review")[];
};

/** How a tenant consents to support access, and for how long. */
export type SupportConsent = {
  readonly by: GranteeInput;
  /** The durations a tenant owner may pick, in seconds. */
  readonly durations: readonly number[];
};

export type SupportAccessOptions<S extends string = string> = {
  /** The role a consented support membership holds. */
  readonly role: string;
  /** The scope the support membership sits in; defaults to `tenant`. */
  readonly on?: S;
  /**
   * Every decision under the support membership denies with `actor-required`
   * without an `act`.
   */
  readonly actorRequired?: boolean;
  readonly consent: SupportConsent;
  /**
   * Permissions a support session never reaches, compiled to deny grants scoped
   * to `via: 'support'`.
   */
  readonly forbid?: readonly (Permission | PermissionTree)[];
  /** The subgroup a consented membership records under `member.group`. */
  readonly group?: string;
};

export type SupportSpec = {
  readonly role: string;
  readonly actorRequired: boolean;
  readonly consent: {
    readonly by: Grantee | readonly Grantee[];
    readonly durations: readonly number[];
  };
  readonly group: string;
};

/**
 * Advisor access: an accountant, auditor or lawyer of one organization (the
 * firm) working inside a client organization through a delegated, expiring
 * membership of a kind only advisor roles may use.
 */
export type AdvisorAccessOptions<S extends string = string> = {
  /** The role an advisor membership holds. */
  readonly role: string;
  /**
   * What the role grants: the most an advisor membership reaches. Allows are
   * clipped to `fields`.
   */
  readonly grants: readonly (
    | Omit<Grant, "role" | "scope">
    | readonly Omit<Grant, "role" | "scope">[]
  )[];
  /** The client scope: the root scope, `tenant` by default. */
  readonly on?: S;
  /**
   * The membership kind (`via`) of advisor memberships, `advisor` by default. A
   * membership of this kind holds advisor roles of this kind and nothing else,
   * and holds nothing without `expiresAt`.
   */
  readonly kind?: string;
  /**
   * The scope the advisor's firm is an instance of: the root scope (a firm that
   * is itself a tenant) or a managing scope.
   */
  readonly from: string;
  /** The longest an advisor invitation may run, in seconds. */
  readonly maxDuration: number;
  /**
   * The field ceiling, by resource name: every allow of the role on a listed
   * resource is clipped to these fields, so no grant of the role reaches a
   * field outside the list.
   */
  readonly fields?: Readonly<Record<string, readonly string[]>>;
  /**
   * Permissions an advisor never reaches, compiled to deny grants scoped to the
   * advisor kind.
   */
  readonly forbid?: readonly (Permission | PermissionTree)[];
  readonly meta?: RoleMeta;
};

export type AdvisorSpec = {
  readonly role: string;
  readonly kind: string;
  /** The declared scope name of the firm. */
  readonly from: string;
  readonly maxDuration: number;
  readonly fields?: Readonly<Record<string, readonly string[]>>;
};

/**
 * A numeric limit on a written field, checked on the row the write produces: a
 * write is granted while `field` is at most `max`. Above it the write is not
 * granted, or, with `above`, waits for the approval it names.
 */
export type GrantCap<T = Record<string, unknown>> = {
  /** The row field the limit reads, such as `discountPercent`. */
  readonly field: unknown extends T ? string : keyof T & string;
  /**
   * The largest value the grant lets through: a finite number or a
   * `tenant.settings.<key>` reference (an unset setting takes `above`).
   */
  readonly max: number | ConditionRef;
  /**
   * What a write above `max` needs. Absent: nothing, the write is not granted
   * by this grant.
   */
  readonly above?: ApprovalOption;
};

export type GrantOptions<T = Record<string, unknown>> = {
  readonly to?: GranteeInput;
  readonly where?: WhereShorthand<T> | Condition;
  readonly check?: WhereShorthand<T> | Condition;
  readonly approval?: ApprovalOption;
  readonly limit?: GrantLimit;
  /**
   * A numeric limit on a written field with an optional approval above it; see
   * `GrantCap`. Allows on actions that write only. `allow` returns the grant
   * for the writes within the limit and, with `above`, a second one for the
   * writes above it.
   */
  readonly cap?: GrantCap<T>;
  readonly reason?: string;
  readonly fields?: readonly (unknown extends T ? string : keyof T & string)[];
  /**
   * A stable name for the grant. On a deny, a `breakGlass` override may lift
   * it; on any grant, it is reported on `decision.matched.name` and on decision
   * events.
   */
  readonly name?: string;
  readonly group?: string;
  /**
   * Display text and app data for the grant, reported on
   * `decision.matched.meta`; never read in evaluation.
   */
  readonly meta?: GrantMeta;
  /**
   * Follow-ups the application owes when this allow grants: each becomes a `{
   * kind: 'app', name, detail? }` obligation on the decision. Allows only.
   */
  readonly obligations?: readonly ObligationInput[];
  /**
   * Purposes of use (`context.purpose`) that make the grant apply;
   * non-portable.
   */
  readonly purpose?: readonly string[];
  /**
   * The grant applies from this instant on (RFC 3339 or an `Instant`); before
   * it an allow denies with `inactive-grant` and a deny does not apply.
   */
  readonly validFrom?: string | Instant;
  /**
   * The grant stops applying at this instant (exclusive; RFC 3339 or an
   * `Instant`).
   */
  readonly validUntil?: string | Instant;
  /**
   * An allow on an instance action counts only on rows whose scope instance (or
   * the whole app, globally) is one where the subject also holds this
   * permission through a role grant without a row condition.
   */
  readonly requires?: Permission | readonly Permission[];
  /**
   * Names of code-defined `approvalPolicies` (from `definePolicy`) that this
   * allow grant is exempt from. Data-driven `ApprovalPolicySource` entries are
   * never exempted. Allows only.
   */
  readonly exempt?: readonly string[];
};

/**
 * A grant's metadata. PermDock carries it to decisions, events, snapshots and
 * the catalog and never reads `x`.
 */
export type GrantMeta = {
  readonly description?: string;
  /**
   * Data the application owns. Plain JSON, checked by `definePolicy(…, { x: {
   * grant } })`.
   */
  readonly x?: AppData;
};

/** An app obligation as declared on an allow: its name, or its name and detail. */
export type ObligationInput =
  | string
  | { readonly name: string; readonly detail?: MetaValue };

/**
 * When a grant applies, in Unix seconds. `from` is inclusive, `until`
 * exclusive; either may be absent. Portable: `where()` drops an inactive grant
 * at the decision clock and generated RLS compares against `now()`.
 */
export type GrantValidity = { readonly from?: number; readonly until?: number };

/**
 * A grant's validity in JSON (snapshots, catalogs, `inactive-grant` details):
 * RFC 3339 bounds.
 */
export type WireValidity = { readonly from?: string; readonly until?: string };

/**
 * The actor a policy delegation is for: an actor kind, narrowed to one id when
 * `id` is set, or to one named client when `client` is set (the name the
 * subject resolver gives a verified client id through `clients`).
 */
export type DelegationTarget = {
  readonly kind: ActorKind;
  readonly id?: string;
  readonly client?: string;
};

/**
 * A normalised policy delegation: holders of `from` let actors matching `to`
 * use `permissions` (keys) on their behalf while `validity` holds, without a
 * token saying so. Attenuation only: the principal's grants still decide.
 */
export type PolicyDelegation = {
  readonly from: Grantee | readonly Grantee[];
  readonly to: DelegationTarget;
  readonly permissions: readonly string[];
  /**
   * The keys of `permissions` whose `readOnlyHint` is true: all a `readOnly`
   * actor may use.
   */
  readonly readOnly: readonly string[];
  readonly validity?: GrantValidity;
};

export type DelegationInput = {
  /**
   * Who hands over: the same subject-only selectors as `approval.by` (a role,
   * `authenticated()`, a plan, `assurance()`); not `relation()`.
   */
  readonly from: GranteeInput;
  /**
   * Which actor may act: `actor('eve')`, an actor kind, `{ kind, id }` for one
   * agent, or `{ kind, client }` for one named OAuth client.
   */
  readonly to: ActorGrantee | string | DelegationTarget;
  /** The leaves or subtrees the actor may use; a deny grant still applies. */
  readonly permissions: readonly (Permission | PermissionTree)[];
  readonly validFrom?: string | Instant;
  readonly validUntil?: string | Instant;
};

/**
 * A declared scope name (or the `tenant` / `team` alias), or the resource a
 * role is held on.
 */
export type RoleScope<S extends string = string> =
  | S
  | Permission
  | PermissionTree
  | readonly (Permission | PermissionTree)[];

export type RoleOptions<S extends string = string> = {
  readonly on?: RoleScope<S>;
  readonly assignable?: boolean;
  /** Roles nobody may hold together with this one in the same scope instance. */
  readonly exclusiveWith?: readonly string[];
  /**
   * Fewest holders a scope instance keeps (checked at commit); default 0. Needs
   * a named-scope `on`.
   */
  readonly min?: number;
  /** Most holders a scope instance may have. Needs a named-scope `on`. */
  readonly max?: number;
  /**
   * The holder count of a scope instance never changes: the role only moves by
   * transfer.
   */
  readonly transferOnly?: boolean;
  /**
   * Roles a holder may assign and revoke. Once any role declares `assigns`, a
   * role nobody lists is assigned only by `meta.manageRoles` holders.
   */
  readonly assigns?: readonly string[];
  /**
   * Membership kinds (`via`) that may hold the role; others hold it for
   * nothing.
   */
  readonly for?: readonly string[];
  readonly meta?: RoleMeta;
  /**
   * Time-boxed activation: the role becomes eligible-only and `activate` mints
   * its membership.
   */
  readonly activation?: ActivationOption;
  /** Reserved for restricted credentials; setting it throws until it ships. */
  readonly restricted?: never;
};

/** Where a grant applies: `'global'`, a declared scope name, or one resource. */
export type GrantScope = string | { readonly resource: string };

export type Grant = {
  readonly permission: Permission;
  readonly effect: "allow" | "deny";
  readonly to: Grantee | readonly Grantee[];
  readonly role: string | null;
  readonly where?: Condition;
  readonly check?: Condition;
  readonly approval?: "human" | ApprovalRequirement;
  readonly portable: boolean;
  /**
   * Set when `portable` is false only because the grant reads the relation
   * graph.
   */
  readonly graph?: true;
  readonly closure?: ClosureGrantFn;
  readonly limit?: GrantLimit;
  readonly fields?: readonly string[];
  readonly scope: GrantScope;
  /**
   * The grant's stable name: a `breakGlass` override lifts a named deny, and
   * `decision.matched.name` reports it.
   */
  readonly name?: string;
  readonly group?: string;
  readonly meta?: GrantMeta;
  /** App obligations an allow adds to its granted decision. */
  readonly obligations?: readonly AppObligation[];
  /**
   * Purposes of use that make the grant apply (`context.purpose`);
   * non-portable.
   */
  readonly purpose?: readonly string[];
  /**
   * Set on a break-glass allow: it overrides named denies and carries
   * obligations.
   */
  readonly breakGlass?: BreakGlassSpec;
  /**
   * The membership kind (`via`) this grant applies under; others never match
   * it.
   */
  readonly viaOnly?: MembershipVia;
  /** Set only on a grant merged from a hosted policy document. */
  readonly hosted?: HostedGrantRef;
  /** When the grant applies; absent means always. */
  readonly validity?: GrantValidity;
  /**
   * Set on a custom-role grant narrowed by a resource level
   * (`CustomRoleGrant.level`).
   */
  readonly level?: string;
  /**
   * Set on a custom-role grant narrowed by a qualifier value
   * (`CustomRoleGrant.qualifier`).
   */
  readonly qualifier?: string;
  /**
   * The permission key the subject must also hold, through a role, on the row's
   * scope instance or globally.
   */
  readonly requires?: readonly string[];
  /** Names of code `approvalPolicies` exempted on this grant. */
  readonly exempt?: readonly string[];
};

/** Which hosted policy document and grant a merged grant came from. */
export type HostedGrantRef = {
  readonly document: string;
  readonly grant: string;
};

export type RoleBinding<S extends string = string> = {
  readonly name: string;
  readonly grants: readonly Grant[];
  readonly on?: RoleScope<S>;
  readonly assignable: boolean;
  readonly exclusiveWith?: readonly string[];
  readonly min?: number;
  readonly max?: number;
  readonly transferOnly?: boolean;
  readonly assigns?: readonly string[];
  readonly for?: readonly string[];
  readonly meta?: RoleMeta;
  /**
   * Time-boxed activation: the role is eligible-only, and `activate` mints its
   * membership.
   */
  readonly activation?: ActivationSpec;
  /**
   * Support access: consent and `actorRequired` for a vendor-support
   * membership.
   */
  readonly support?: SupportSpec;
  /** Advisor access: the kind, firm scope and ceiling of an advisor role. */
  readonly advisor?: AdvisorSpec;
};

export type ValidateMode = "boundary" | "always" | "never";

/**
 * The declared scopes, in declaration order; empty when the policy declares
 * none.
 */
export type PolicyScopes = readonly Scope[];

export type PolicyVocabulary = {
  readonly permissions: PermissionTree;
  readonly roles?: RoleTree;
  readonly plans?: PlanTree;
};

export type VocabularyFromInput<Input> = Input extends PolicyVocabulary
  ? Input
  : {
      readonly permissions: Input & PermissionTree;
      readonly roles?: RoleTree;
      readonly plans?: PlanTree;
    };

export type Policy<
  TUser = unknown,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
  S extends PolicyScopesInput = PolicyScopesInput,
> = {
  readonly permissions: V["permissions"];
  readonly roles: readonly RoleBinding[];
  readonly rolesByName: ReadonlyMap<string, RoleBinding>;
  readonly grants: readonly Grant[];
  readonly vocabulary: V;
  readonly scopes: PolicyScopes;
  // Bivariant in `TUser`, so a `Policy<User>` passes where a `Policy` is accepted.
  // oxlint-disable-next-line typescript/method-signature-style -- bivariant in TUser
  principal(user: TUser): TPrincipal | null;
  // oxlint-disable-next-line typescript/method-signature-style -- bivariant in TUser
  subject(user: TUser): TPrincipal | null;
  // oxlint-disable-next-line typescript/method-signature-style -- bivariant in TUser
  context?(
    user: TUser,
  ):
    | Readonly<Record<string, unknown>>
    | Promise<Readonly<Record<string, unknown>>>;
  readonly validate: ValidateMode;
  readonly onDenied?: (decision: unknown) => never | void;
  readonly fingerprint: string;
  readonly resources: ReadonlyMap<string, ResourceNode>;
  /**
   * The app data schemas `definePolicy` was given; symbol-keyed so freezing the
   * policy leaves the schemas alone.
   */
  readonly [POLICY_X]?: PolicyAppDataSchemas;
  readonly [POLICY_SCOPES]?: S;
  readonly providers?: readonly DecisionProvider[];
  /**
   * Permission keys a hosted policy document may grant or deny; empty by
   * default.
   */
  readonly hostable: readonly string[];
  /**
   * Permission keys that deny with `stale-credentials` when the subject's token
   * is behind the source.
   */
  readonly fresh?: readonly string[];
  /**
   * Policy delegations in declaration order; absent or empty when the policy
   * declares none.
   */
  readonly delegations?: readonly PolicyDelegation[];
  /**
   * Grant levels by resource (`resource(…, { levels })`), normalised; absent
   * when none are declared.
   */
  readonly levels?: PolicyLevels;
  /** Resources declared with `orderedLevels: true`, sorted; absent when none. */
  readonly orderedLevels?: readonly string[];
  /**
   * Resource name to its qualifier field (`resource(…, { qualifier })`); absent
   * when none is declared.
   */
  readonly qualifiers?: PolicyQualifiers;
  /**
   * Coarse OAuth scopes in declaration order; absent when the policy declares
   * none.
   */
  readonly oauthScopes?: readonly PolicyOAuthScope[];
  /** `selfData` in declaration order; absent when the policy declares none. */
  readonly selfData?: readonly PolicySelfData[];
  /** `memberVia` as declared; absent when any membership counts. */
  readonly memberVia?: readonly MembershipVia[];
  /** Code-defined approval policies declared in `definePolicy`. */
  readonly approvalPolicies?: readonly LoadedApprovalPolicy[];
  readonly index: PolicyIndex;
};

/**
 * A coarse OAuth scope an authorization server issues (`mcp:read`) and the
 * permission keys it covers, with their own scopes (`task:read`).
 */
export type PolicyOAuthScope = {
  readonly scope: string;
  readonly permissions: readonly string[];
  readonly scopes: readonly string[];
};

/**
 * Lookups built once per policy, so a decision does not rescan every role and
 * grant.
 */
export type PolicyIndex = {
  readonly declaredRoles: ReadonlySet<string>;
  readonly supports: readonly SupportSpec[];
  /** The `via` of each support membership that demands an actor. */
  readonly actorVias: ReadonlySet<string>;
  /** The membership kinds of advisor access: only advisor roles count on them. */
  readonly advisorKinds: ReadonlySet<string>;
  /** The grants `grantList` returns, by permission key, in the same order. */
  readonly grantsByKey: ReadonlyMap<string, readonly Grant[]>;
  /** What custom-role resolution shares: ceilings and grants by role. */
  readonly resolve: ResolveIndex;
  /**
   * `clientBundle(policy)` and the canonical grants it was built from, filled
   * on first use under the policy itself. A `WeakMap`, so freezing the index
   * leaves it writable.
   */
  readonly bundle: WeakMap<object, BundleMemo>;
  /**
   * The `customRoleRecord` of each tenant (`null` for the global roles), filled
   * on first use under the list of custom roles it was built from.
   */
  readonly customRecords: WeakMap<object, Map<string | null, CustomRecordMemo>>;
  /**
   * The OAuth scopes reachable by any permission in the policy, cached per
   * immutable policy object for `permdock/mcp`.
   */
  readonly mcpScopes: WeakMap<object, ReadonlySet<string>>;
};

/** What `customRoleRecord` derives once per list of roles and tenant. */
export type CustomRecordMemo = {
  readonly record: CustomRoleRecord;
  /** The canon of each role's grants, in grant order. */
  readonly expected: ReadonlyMap<string, readonly string[]>;
};

/** What `clientBundle` derives once per policy. */
export type BundleMemo = {
  readonly bundle: ClientBundle;
  readonly expected: ReadonlyMap<string, readonly string[]>;
  /** The canon of the bundle's shared group, in grant order. */
  readonly shared?: readonly string[];
};

export type GrantCondition<T, K extends PermissionKind> = K extends "collection"
  ? Omit<GrantOptions<T>, "where" | "fields"> | ClosureGrantFn<T>
  : GrantOptions<T> | ClosureGrantFn<T>;

/** Resource name to the field its qualifier narrows on. */
export type PolicyQualifiers = Readonly<Record<string, string>>;

/** Resource name to level name to its normalised condition. */
export type PolicyLevels = Readonly<
  Record<string, Readonly<Record<string, Condition>>>
>;

/**
 * Standard Schemas for the app data a policy carries. `grant` checks every
 * grant's `meta.x` at `definePolicy` and throws on invalid data; `membership`
 * checks `Membership.x` as each subject resolves, dropping an invalid `x`
 * (never the membership) with an `on('auth')` event of reason `schema`.
 */
export type PolicyAppDataSchemas = {
  readonly grant?: AppDataSchema<unknown>;
  readonly membership?: AppDataSchema<unknown>;
};

export type PolicyOptions<
  TUser,
  TPrincipal extends Principal,
  S extends PolicyScopesInput = PolicyScopesInput,
> = {
  readonly x?: PolicyAppDataSchemas;
  readonly roles?: readonly RoleBinding<ScopeNames<S>>[];
  readonly grants?: readonly (
    | Omit<Grant, "role" | "scope">
    | readonly Omit<Grant, "role" | "scope">[]
    | Grant
  )[];
  /**
   * Named scopes in order, each with the row field holding its id and an
   * optional parent (`within`, an earlier scope). `tenant` and `team` alias the
   * first and second scope.
   */
  readonly scopes?: S;
  /**
   * Maps the application's user to the principal PermDock decides for; `null`
   * is anonymous.
   */
  readonly subject: (user: TUser) => TPrincipal | null;
  readonly context?: (
    user: TUser,
  ) =>
    | Readonly<Record<string, unknown>>
    | Promise<Readonly<Record<string, unknown>>>;
  readonly validate?: ValidateMode;
  readonly onDenied?: (decision: unknown) => never | void;
  readonly providers?: readonly DecisionProvider[];
  /**
   * Leaves or subtrees a hosted policy document (`PolicySource`) may touch. The
   * default is none, so a policy without it ignores every hosted grant.
   */
  readonly hostable?: readonly (Permission | PermissionTree)[];
  /**
   * Sensitive permissions that need an up-to-date token: when the subject's
   * memberships come from a token behind the `MembershipSource` version, they
   * deny with `stale-credentials`.
   */
  readonly fresh?: readonly (Permission | PermissionTree)[];
  /**
   * Standing delegations: holders of `from` let actors matching `to` use
   * `permissions` for them without a token saying so. A token delegation on the
   * call still applies as well; both must cover.
   */
  readonly delegations?: readonly DelegationInput[];
  /**
   * Coarse OAuth scopes the authorization server issues, each covering
   * permissions: a token holding `mcp:read` is delegated every permission
   * listed under it, as if it held each permission's own scope. Scope
   * challenges name the first coarse scope that covers the permission.
   */
  readonly oauthScopes?: Readonly<
    Record<string, readonly (Permission | PermissionTree)[]>
  >;
  /**
   * Rows `permdock.check()` decides on when the call passes no `data`: the
   * subject's own row for permissions such as `profile.update`, built from the
   * principal. Each entry covers its permissions; the first entry that covers a
   * permission wins. Such a permission is checked without a tenant.
   */
  readonly selfData?: readonly SelfDataInput<TPrincipal>[];
  /**
   * The membership `via` values that make the subject a member of a tenant for
   * `permdock.check()`. A denial in a tenant where the subject holds no live
   * membership with one of them is `no-membership`. Default: any membership.
   */
  readonly memberVia?: readonly MembershipVia[];
  /** Code-defined approval policies declared in `definePolicy`. */
  readonly approvalPolicies?: readonly ApprovalPolicy[];
};

/** One `selfData` entry of `definePolicy`. */
export type SelfDataInput<TPrincipal extends Principal = Principal> = {
  readonly permissions: readonly (Permission | PermissionTree)[];
  /** The row to decide on, built from the principal; never from a request. */
  readonly data: (principal: TPrincipal) => Readonly<Record<string, unknown>>;
};

/** A normalised `selfData` entry: the permission keys it covers and its row. */
export type PolicySelfData = {
  readonly permissions: readonly string[];
  // Bivariant in the principal, so a `Policy<User, P>` passes where a `Policy` is accepted.
  // oxlint-disable-next-line typescript/method-signature-style -- bivariant in the principal
  data(principal: Principal): Readonly<Record<string, unknown>>;
};

export type MembershipFixture = {
  readonly principal?: string;
  readonly tenant?: string;
  readonly roles: readonly string[];
};

export type SeparationConflict = {
  readonly principal: string;
  readonly tenant?: string;
  readonly roles: readonly [string, string];
};

export type PrincipalOf<P> =
  P extends Policy<unknown, infer TPrincipal> ? TPrincipal : Principal;

export type SubjectOf<P> = {
  readonly principal: PrincipalOf<P> | null;
  readonly actor?: Actor;
  readonly delegation?: Delegation;
  readonly context: Readonly<Record<string, unknown>>;
  readonly session?: string;
  readonly expiresAt?: number;
};
