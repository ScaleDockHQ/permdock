import type { OperationMeta } from "../core/operations.ts";
import type { ResourceRelation } from "../core/permission-types.ts";

export type CatalogUsage = {
  readonly file: string;
  readonly line: number;
  readonly call: string;
};

export type CatalogPermission = {
  readonly key: string;
  readonly scope: string;
  readonly resource: string;
  readonly action: string;
  readonly arity: "instance" | "collection";
  readonly meta: Readonly<Record<string, unknown>>;
  readonly usages: readonly CatalogUsage[];
  /**
   * Keys the permission was renamed from (`definePermissions` `renamed`),
   * sorted; absent when none.
   */
  readonly renamedFrom?: readonly string[];
  /**
   * Level names a custom role may pick for the permission (`resource(…, {
   * levels })`); absent when none.
   */
  readonly levels?: readonly string[];
  /**
   * `true` when `levels` run from narrowest to widest (`resource(…, {
   * orderedLevels: true })`); absent otherwise.
   */
  readonly orderedLevels?: true;
  /**
   * The field a custom-role grant of the permission may be qualified on
   * (`resource(…, { qualifier: { field } })`); absent when none.
   */
  readonly qualifier?: string;
  /** Present only when the policy lists the permission in `hostable`. */
  readonly hostable?: true;
  /**
   * The action's `meta.answers`: the better-supabase actions it answers,
   * sorted; absent when none.
   */
  readonly answers?: readonly string[];
  /** States a transition action may run from (`meta.from`); absent when none. */
  readonly from?: readonly string[];
  /** Action class (`meta.class`); absent when none. */
  readonly class?: string;
  /**
   * `true` when a code grant for the key has a condition beyond role and scope,
   * so the SQL helpers alone cannot enforce it, and when the catalog was built
   * without the policy, which leaves it unknown.
   */
  readonly rowConditions: boolean;
  /**
   * The approvals code allows on this permission require; a hosted grant must
   * meet each.
   */
  readonly approvals?: readonly CatalogApproval[];
  /** Present when a `breakGlass` override targets this permission. */
  readonly breakGlass?: CatalogBreakGlass;
};

/** A break-glass override as the catalog carries it. */
export type CatalogBreakGlass = {
  readonly overrides: readonly string[];
  readonly purpose?: readonly string[];
  readonly reason: boolean;
  /** Seconds. */
  readonly maxDuration?: number;
  readonly obligations: readonly string[];
};

export type CatalogApproval =
  | "human"
  | {
      readonly by?: unknown;
      readonly combine?: "any" | "all" | "sequential";
      readonly stages?: readonly {
        readonly by: unknown;
        readonly quorum?: number;
      }[];
      readonly mode?: "confirm" | "authorize";
      readonly fallback?: "confirm";
      readonly staleOn?: "resource-change";
      /** `relation()` selectors whose holders on the row never approve. */
      readonly excludes?: readonly unknown[];
      readonly quorum?: number;
      /** Seconds. */
      readonly ttl?: number;
      /** `after` is seconds from the request's creation. */
      readonly escalation?: { readonly after: number; readonly to: unknown };
    };

export type CatalogResource = {
  readonly id: string;
  readonly schema: unknown;
  readonly definedIn?: string;
  /** `resource(…, { parent })`: the row field that holds the parent row's id. */
  readonly parent?: { readonly field: string; readonly resource: string };
  /** `resource(…, { links })`: to-one links `through` walks; absent when none. */
  readonly links?: Readonly<
    Record<string, { readonly field: string; readonly resource: string }>
  >;
  /**
   * `'hide'` answers a denied check on a loaded row as if the row did not
   * exist; absent for `'reveal'`.
   */
  readonly disclosure?: "hide";
  /** `resource(…, { audit })`: reads are logged per record under a purpose. */
  readonly audit?: {
    readonly reads: "logged";
    readonly purposes: readonly string[];
  };
  /** Set when a rowless instance check reads the principal's own row. */
  readonly self?: true;
  readonly relations?: Readonly<Record<string, ResourceRelation>>;
  /** The row field an `approval: { staleOn: 'resource-change' }` binds to. */
  readonly version?: string;
  /** The boolean column that keeps ancestor grants out of a row. */
  readonly restricted?: string;
  readonly restrictedStops?: readonly string[];
  /** `resource(…, { meta })`: titles plus the app's own `x`; absent when empty. */
  readonly meta?: Readonly<Record<string, unknown>>;
};

export type CatalogRole = {
  readonly key: string;
  /** A declared scope name, or `resource`; absent for a global role. */
  readonly on?: string;
  readonly assignable?: boolean;
  /** Fewest holders per scope instance; absent when 0. */
  readonly min?: number;
  readonly max?: number;
  readonly transferOnly?: true;
  readonly assigns?: readonly string[];
  /** Membership kinds (`via`) that may hold the role. */
  readonly for?: readonly string[];
  readonly exclusiveWith?: readonly string[];
  readonly audience?: string;
  /**
   * Present when the role is eligible-only and activated with
   * `permdock.activate`.
   */
  readonly activation?: CatalogActivation;
  /** Present when the role is a `supportAccess` role. */
  readonly supportAccess?: CatalogSupportAccess;
};

/** A role activation as the catalog carries it. */
export type CatalogActivation = {
  /** Seconds. */
  readonly maxDuration?: number;
  readonly justification: "required" | "optional";
  readonly approval?: boolean;
  readonly assurance?: {
    readonly maxAge?: number;
    readonly acr?: readonly string[];
    readonly amr?: readonly string[];
  };
};

/** A support-access role as the catalog carries it. */
export type CatalogSupportAccess = {
  readonly actorRequired: boolean;
  readonly group: string;
  /** Seconds. */
  readonly durations: readonly number[];
};

/** One declared scope, in declaration order. */
export type CatalogScope = {
  readonly name: string;
  readonly key: string;
  readonly within?: string;
};

/** A grant's `validFrom` / `validUntil` window in RFC 3339. */
export type CatalogValidity = {
  readonly from?: string;
  readonly until?: string;
};

/**
 * One code grant as the catalog carries it: the normalised shape `definePolicy`
 * produced, minus closures. `permdock diff` compares these; a hosted document
 * is authored against them.
 */
export type CatalogGrant = {
  readonly permission: string;
  readonly effect: "allow" | "deny";
  /** The role binding the grant came from; `null` for a top-level grant. */
  readonly role: string | null;
  /** The grantee selector, or an array for an intersection, in its JSON form. */
  readonly to: unknown;
  /** `global`, a declared scope name, or `{ resource }`. */
  readonly scope: string | { readonly resource: string };
  /** Portable condition on the current row; absent on a non-portable grant. */
  readonly where?: unknown;
  /** Portable condition on the next row; absent on a non-portable grant. */
  readonly check?: unknown;
  readonly approval?: CatalogApproval;
  readonly fields?: readonly string[];
  readonly validity?: CatalogValidity;
  readonly name?: string;
  readonly purpose?: readonly string[];
  /**
   * The permission key the subject must also hold through a role on the row's
   * scope instance (`requires`).
   */
  readonly requires?: string | readonly string[];
  readonly limit?: {
    readonly count: number;
    /** Seconds. */
    readonly per: number;
    /** What the count belongs to; absent means `'principal'`. */
    readonly by?: "principal" | "actor" | "credential" | "bot" | "client";
    readonly mode?: "hard" | "soft";
  };
  /**
   * Present when the grant is a closure, reads the relation graph or is opaque;
   * `where` and `check` are then omitted.
   */
  readonly portable?: false;
  /**
   * Present when `where` or `check` reads the clock, so a client knows the
   * answer can change without a new snapshot.
   */
  readonly clock?: true;
  /**
   * The grant's `meta`: a description plus the app's own `x`; absent when
   * empty.
   */
  readonly meta?: Readonly<Record<string, unknown>>;
};

/** `permissions.catalog.json`, validated by `schemas/catalog-v2.json`. */
export type CatalogDocument = {
  readonly $schema: string;
  readonly version: 2;
  readonly generatedAt: string;
  readonly generator: string;
  /**
   * `catalogFingerprint` of this document; what hosted documents pin as
   * `catalog`.
   */
  readonly fingerprint?: string;
  readonly resources: Readonly<Record<string, CatalogResource>>;
  readonly permissions: readonly CatalogPermission[];
  /** The policy's scopes in order; absent when it declares none. */
  readonly scopes?: readonly CatalogScope[];
  readonly roles?: readonly CatalogRole[];
  readonly plans?: readonly { readonly key: string }[];
  /**
   * Every code grant, canonically ordered; present when the catalog was built
   * with the policy.
   */
  readonly grants?: readonly CatalogGrant[];
  /**
   * The policy's standing delegations, canonically ordered; present when the
   * policy declares any.
   */
  readonly delegations?: readonly CatalogDelegation[];
  /**
   * The `defineOperations` map in definition order; present when the config
   * names an `operations` module.
   */
  readonly operations?: readonly CatalogOperation[];
  /**
   * The policy's coarse OAuth scopes, sorted by scope; present when the policy
   * declares any.
   */
  readonly oauthScopes?: readonly CatalogOAuthScope[];
};

/**
 * One `definePolicy({ oauthScopes })` entry: the coarse scope an authorization
 * server issues and the permission keys it covers, sorted by code point.
 */
export type CatalogOAuthScope = {
  readonly scope: string;
  readonly permissions: readonly string[];
};

/**
 * One `defineOperations` entry: its name, the permission keys it is bound to,
 * and its meta.
 */
export type CatalogOperation = {
  readonly name: string;
  readonly permission: string;
  readonly results?: string;
  readonly meta: OperationMeta;
};

/**
 * One `definePolicy({ delegations })` entry: who hands over, to which actor,
 * which permission keys, and when.
 */
export type CatalogDelegation = {
  readonly from: unknown;
  readonly to: {
    readonly kind: string;
    readonly id?: string;
    readonly client?: string;
  };
  readonly permissions: readonly string[];
  readonly validity?: CatalogValidity;
};
