import type { RlsPermissionRef } from "./types-rls-surfaces.ts";

/** Column names of the table `rls.approvals.tenantPolicies` writes. */
export type RlsApprovalPolicyColumns = {
  readonly id?: string;
  readonly tenant?: string;
  readonly name?: string;
  readonly body?: string;
  readonly enabled?: string;
  readonly createdAt?: string;
};

export type RlsApprovalPolicies = {
  /** The permission key whose holders in a tenant edit its policies. */
  readonly manage: string;
  /**
   * The table, as `table` or `schema.table`; the helper schema's
   * `approval_policies` by default. It is created when missing.
   */
  readonly table?: string;
  /**
   * The function `tableApprovalPolicySource` reads, in the helper schema;
   * `permdock_approval_policies_for` by default. Pass the same name as
   * `function` to the source.
   */
  readonly function?: string;
  readonly columns?: RlsApprovalPolicyColumns;
  /**
   * Where the `ApprovalPolicy` sits inside the body column, as object keys; the
   * column itself by default. The constraint requires an `approval` key there.
   */
  readonly path?: readonly string[];
};

/** `rls.approvals.managers` as an edge table: one row per user and manager. */
export type RlsApprovalManagerEdges = {
  /** `table` or `schema.table`. */
  readonly table: string;
  /** The column holding the user's id. */
  readonly user: string;
  /** The column holding the id of that user's manager. */
  readonly manager: string;
  /**
   * The column holding the tenant each edge belongs to. Required when the
   * policy has a tenant scope: both walks keep only the edges of the request's
   * tenant, so the table or view must expose it.
   */
  readonly tenant?: string;
  /**
   * The app's row table whose rows belong to the users of the edges, such as
   * `employees`. With it the edge form writes the same four row helpers as the
   * self-referencing form, walking the edges and answering in row ids.
   */
  readonly rows?: RlsApprovalManagerEdgeRows;
};

/** `rls.approvals.managers.rows`: the row table of the edge form. */
export type RlsApprovalManagerEdgeRows = {
  /** `table` or `schema.table`. */
  readonly table: string;
  /** The row's own id column. Default `id`. */
  readonly id?: string;
  /** The column holding the row's user id. */
  readonly user: string;
  /** The tenant column; required when the edges have `tenant`. */
  readonly tenant?: string;
};

/**
 * Who filed a request row: a column holding the user id, or a column pointing
 * at a row of another table that holds it, such as `employee_id` into
 * `employees`.
 */
export type RlsApprovalDeciderRequester =
  | string
  | {
      /** The column of the request row that points at the other table. */
      readonly column: string;
      /** `table` or `schema.table`. */
      readonly table: string;
      /** The other table's id column. Default `id`. */
      readonly id?: string;
      /** The other table's user column. */
      readonly user: string;
    };

/**
 * One entry of `rls.approvals.deciders`: a request table whose rows a manager
 * up the requester's chain decides. It writes `permdock_<name>_decides(p_id)
 * returns boolean` and `permdock_<name>_decides_many(p_ids) returns <id
 * type>[]`, the `decider` and `deciderMany` functions better-supabase's leave,
 * expenses and time-entries blocks take.
 */
export type RlsApprovalDecider = {
  /** `table` or `schema.table`. */
  readonly table: string;
  /** The request's id column. Default `id`. */
  readonly id?: string;
  /** The id column's Postgres type. Default `uuid`. */
  readonly idType?: string;
  /** Who filed the request. */
  readonly requester: RlsApprovalDeciderRequester;
  /**
   * The request's tenant column. Required when `rls.approvals.managers` has
   * `tenant`: the walk keeps only that tenant's edges.
   */
  readonly tenant?: string;
  /**
   * The resource a cover must list to count, passed as `p_resource` to
   * `permdock_request_approver_ids`. Without it only covers for every resource
   * count.
   */
  readonly resource?: string;
  /**
   * The permission this decider approves, such as
   * `permissions.expense.approve`. A cover limited to `permissions` counts when
   * it lists this key, as `approvalsHandler` counts it for a request of that
   * permission; without it only covers for every permission count.
   */
  readonly permission?: RlsPermissionRef;
  /** Only rows whose column equals the value, or one of the values. */
  readonly match?: Readonly<Record<string, string | readonly string[]>>;
  /**
   * Walk the requester's own row up a self-referencing manager column instead
   * of the user edges of `rls.approvals.managers`, so a requester or a manager
   * in the middle of the chain without a user account does not end the walk.
   * Each row up the chain resolves to its user at the end; a row without one
   * decides nothing but passes the walk on. `requester` must be the object form
   * pointing at `table`.
   *
   * Deprecated: set `rls.approvals.managers.chain` instead, so every decider
   * and row helper shares one walk. This keeps working; `permdock doctor`
   * reports it as PD163. It is not tagged `@deprecated` because the generator
   * itself still reads it.
   */
  readonly chain?: RlsApprovalDeciderChain;
  /**
   * How many steps up the chain the walk goes. Default 8, or the `depth` of
   * `rls.approvals.managers.chain`; at most 32. Needs `chain` here or
   * `rls.approvals.managers.chain`.
   */
  readonly depth?: number;
};

/** `rls.approvals.deciders.<name>.chain`: the table the walk follows. */
export type RlsApprovalDeciderChain = {
  /** `table` or `schema.table`; the table `requester` points at. */
  readonly table: string;
  /** The row's own id column. Default `id`. */
  readonly id?: string;
  /** The column holding the id of the manager's row in the same table. */
  readonly reportsTo: string;
  /** The column holding the row's user id; null for a row without an account. */
  readonly user: string;
  /**
   * The tenant column. Required when the decider has `tenant`: each step stays
   * in its row's tenant.
   */
  readonly tenant?: string;
  /**
   * Which manager rows decide. The walk passes an inactive manager on, as it
   * does a row without an account: the inactive manager and their covers decide
   * nothing, and the managers above still do.
   */
  readonly active?: RlsApprovalManagerActive;
};

/**
 * Which rows of a self-referencing manager table count. A row counts when
 * `status` is in `active`, when it is not in `inactive`, or both, and when
 * `endsOn` is null or not before today in `timeZone`. Set `status` with a list,
 * `endsOn`, or both.
 */
export type RlsApprovalManagerActive = {
  readonly status?: string;
  readonly active?: readonly string[];
  readonly inactive?: readonly string[];
  /**
   * A `date` column holding the row's last active day. The row counts through
   * that day and stops counting the day after.
   */
  readonly endsOn?: string;
  /**
   * The IANA time zone whose date `endsOn` is compared with. Default `UTC`.
   * Needs `endsOn`.
   */
  readonly timeZone?: string;
};

/**
 * `rls.approvals.managers` as a self-referencing table, such as `employees`:
 * each row has its own id, the id of its manager's row and the user it belongs
 * to. Besides the user helpers this form adds `permdock_manages_row`,
 * `permdock_managed_row_ids_in`, `permdock_managed_row_ids` and
 * `permdock_accessible_row_ids`, which answer in row ids.
 */
export type RlsApprovalManagerRows = {
  /** `table` or `schema.table`. */
  readonly table: string;
  /** The row's own id column. */
  readonly id: string;
  /** The column holding the id of the manager's row in the same table. */
  readonly reportsTo: string;
  /** The column holding the row's user id. */
  readonly user: string;
  /** The tenant column; required when the policy has a tenant scope. */
  readonly tenant?: string;
  readonly active?: RlsApprovalManagerActive;
};

/**
 * `rls.approvals.managers.chain`: the self-referencing table every walk
 * follows. A row without a user account, and a manager row that is inactive,
 * pass the walk on and decide nothing; the managers above them still do, and so
 * do their covers. The user helpers, the row helpers and every decider share
 * this one walk, so they admit the same approvers.
 */
export type RlsApprovalManagerChain = {
  /** `table` or `schema.table`. */
  readonly table: string;
  /** The row's own id column. Default `id`. */
  readonly id?: string;
  /** The column holding the id of the manager's row in the same table. */
  readonly reportsTo: string;
  /** The column holding the row's user id; null for a row without an account. */
  readonly user: string;
  /** The tenant column; required when the policy has a tenant scope. */
  readonly tenant?: string;
  readonly active?: RlsApprovalManagerActive;
  /**
   * How many steps up the walk goes for `permdock_request_approver_ids`, the
   * row helpers and the deciders. Default 8; at most 32, the bound of
   * `manager({ levels })`. A decider's own `depth` overrides it.
   */
  readonly depth?: number;
};

/**
 * `rls.approvals.managers` as a chain of rows: the same helpers as the
 * self-referencing form, with a requester or a manager without a user account
 * passing the walk on instead of ending it.
 */
export type RlsApprovalManagerChained = {
  readonly chain: RlsApprovalManagerChain;
};

export type RlsApprovalManagers =
  | RlsApprovalManagerEdges
  | RlsApprovalManagerRows
  | RlsApprovalManagerChained;

/**
 * `rls.approvals` on a table the app already has: the store functions keep each
 * request's body in `body` and its token in `token` (both added when missing)
 * and read every field from the body; `mirror` copies request fields into the
 * app's own columns on each write, converted to their types.
 */
export type RlsApprovalsAdopt = {
  readonly store?: boolean;
  /**
   * Compile approval grants into RLS policies that check for an approved,
   * unconsumed request in the approval store for the caller, permission and
   * row. Off by default.
   */
  readonly grants?: boolean;
  /**
   * `table` or `schema.table`. Without it the store is the generated
   * `approval_requests`.
   */
  readonly table?: string;
  /**
   * Add `approval_delegations`, the out-of-office covers a user writes for
   * themselves, and the four-argument `permdock_is_approver` that answers for a
   * delegate inside an active cover. `tableApprovalDelegationSource` reads the
   * same rows for `approvalsHandler`. Off by default.
   */
  readonly delegations?: boolean;
  /**
   * Add `approval_policies`, the approval requirements a tenant keeps as data,
   * and `permdock_approval_policies_for`, which `tableApprovalPolicySource`
   * reads. A holder of the `manage` permission key in a tenant writes that
   * tenant's rows; rows with `tenant` null are platform floors, written only by
   * the table owner. Off by default.
   */
  readonly tenantPolicies?: RlsApprovalPolicies;
  /**
   * The app's table that names each user's manager, so `manager()` approvers
   * match in SQL: `permdock_manages` walks it and the four-argument
   * `permdock_is_approver` calls it. Off by default.
   */
  readonly managers?: RlsApprovalManagers;
  /**
   * Request tables decided by the requester's managers, keyed by a name in
   * snake_case. Each writes a `permdock_<name>_decides` and
   * `permdock_<name>_decides_many` pair. Needs `managers`.
   */
  readonly deciders?: Readonly<Record<string, RlsApprovalDecider>>;
  /** A text column unique per request. Default `token`. */
  readonly token?: string;
  /** A jsonb column holding the `ApprovalRequest`. Default `body`. */
  readonly body?: string;
  readonly open?: "insert" | "attach";
  readonly schema?: string;
  /** Request fields copied into the app's columns, field to column. */
  readonly mirror?: {
    readonly status?: string;
    readonly permission?: string;
    readonly tenant?: string;
    readonly principalId?: string;
    readonly actorId?: string;
    readonly session?: string;
    readonly approvals?: string;
    readonly createdAt?: string;
    readonly expiresAt?: string;
    readonly resolvedAt?: string;
    readonly resolvedBy?: string;
    readonly consumedAt?: string;
  };
};

export type RlsApiKeys = {
  readonly claim?: string;
  readonly scopes?: string;
  readonly tenant?: string;
  readonly roles?: string;
  readonly serviceRoles?: readonly string[];
};
