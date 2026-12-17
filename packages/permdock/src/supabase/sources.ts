import type { MemberEntry, MembershipSource } from "../core/interfaces.ts";
import type { SqlQuery } from "../core/sql.ts";
import type { Membership } from "../core/subject.ts";
import type { SupabaseManifestMembership } from "./manifest.ts";
import type { Shape } from "./membership-sql.ts";
import type {
  RoleColumn,
  RoleGuard,
  RoleKeys,
  RoleSource,
  RoleSpec,
} from "./roles.ts";
import type { RoleMap, RoleThrough, SupabaseSuspension } from "./types.ts";

import { readAppData } from "../core/app-data.ts";
import { compact, isRecord } from "../core/compact.ts";
import {
  qualifySqlTable,
  quoteQualifiedTable,
  quoteSqlIdent,
  quoteSqlLiteral,
  sqlRows,
} from "../core/sql.ts";
import { col, filters, selectOf, sqlOf } from "./membership-sql.ts";
import { columnManifest, roleColumn, roleManifest } from "./roles.ts";

export type { SqlQuery } from "../core/sql.ts";

export type MembershipPlansOption = {
  readonly table: string;
  readonly tenant: string;
  readonly plan: string;
  readonly expiresAt?: string;
};

type Common = {
  readonly table: string;
  /**
   * Runs the lookups; without it the source only describes SQL (for the token
   * hook `permdock generate` writes).
   */
  readonly query?: SqlQuery;
  /**
   * Drop suspended users and memberships under suspended instances, like
   * `rls.suspension`.
   */
  readonly suspension?: SupabaseSuspension;
  /**
   * Per-tenant plans table (same shape as `rls.plans`); populates
   * `Membership.plans` on root-scope memberships in process.
   */
  readonly plans?: MembershipPlansOption;
};

export type MembershipTableOptions = Common & {
  /**
   * Column names; `user`, `scope`, `id` and `role` default to `user_id`,
   * `scope`, `scope_id`, `role`.
   */
  readonly columns?: {
    /** The user id column, or a reference to a table that holds the user id. */
    readonly user?: string | RoleThrough;
    readonly scope?: string;
    readonly id?: string;
    /** A `jsonb` column of ancestor ids keyed by scope name. */
    readonly within?: string;
    /**
     * The role key column, a reference to a roles table that holds the key, or
     * several of them: the row holds every non-null key.
     */
    readonly role?: RoleSpec;
    readonly via?: string;
    readonly expiresAt?: string;
    readonly disabledAt?: string;
    /** The principal id that wrote the membership (`grantedBy`). */
    readonly grantedBy?: string;
    /** Free-text justification recorded on the membership (`reason`). */
    readonly reason?: string;
    /** A subgroup column filling `member.group`. */
    readonly group?: string;
    /**
     * A text column; the value `idp` marks the row as owned by the identity
     * provider.
     */
    readonly managedBy?: string;
    /** A `text[]` column of seats. */
    readonly seats?: string;
    /** A `jsonb` column of app data (`Membership.x`); never written into claims. */
    readonly x?: string;
  };
};

export type MembershipJunctionOptions = Common & {
  /** The declared scope every row is a membership of. */
  readonly scope: string;
  /**
   * The user id column (default `user_id`), or a reference to a table that
   * holds the user id.
   */
  readonly user?: string | RoleThrough;
  /** The column holding the scope instance id. Default `<scope>_id`. */
  readonly id?: string;
  /** Ancestor id columns keyed by scope name. */
  readonly within?: Readonly<Record<string, string>>;
  /**
   * A role column, a reference to a roles table that holds the key, fixed roles
   * every row holds (a contact table with no role column), or `{ sources }`:
   * several role columns whose non-null keys the row holds.
   */
  readonly roles:
    | string
    | RoleThrough
    | RoleMap
    | readonly string[]
    | { readonly sources: readonly RoleSource[] };
  /** The membership kind every row has (`contact`, `staff`, `partner`). */
  readonly via?: string;
  readonly expiresAt?: string;
  readonly disabledAt?: string;
  /** The principal id that wrote the membership (`grantedBy`). */
  readonly grantedBy?: string;
  /** Free-text justification recorded on the membership (`reason`). */
  readonly reason?: string;
  /** A subgroup filling `member.group`: a fixed name every row has, or a column. */
  readonly group?: string | { readonly column: string };
  /**
   * `idp` when the identity provider owns every row, or a text column holding
   * `idp` per row.
   */
  readonly managedBy?: "idp" | { readonly column: string };
  /** A `text[]` column of seats. */
  readonly seats?: string;
  /** A `jsonb` column of app data (`Membership.x`); never written into claims. */
  readonly x?: string;
};

/**
 * What the token hook `permdock generate` writes compiles; the same SQL the
 * source runs.
 */
export type MembershipSql = {
  readonly table: string;
  /**
   * The table's user column: the user id, or with `userThrough` the reference
   * to the row holding it.
   */
  readonly user: string;
  /**
   * The table that holds the user id when `user` references it; a change of
   * that id bumps the old and the new user.
   */
  readonly userThrough?: RoleKeys;
  /**
   * `<table>.<user>%type`: the PL/pgSQL type of the user id column, for a
   * variable `select` compares with.
   */
  readonly userType: string;
  /**
   * The `select` of claim rows for one user, with every filter applied. `user`
   * must have the column's type (a `userType` variable, or an untyped `$1`
   * Postgres infers): the column is compared uncast so its index applies.
   * `keep` adds the `keep` column; it defaults to `keeps`, and a `union` with a
   * source that keeps passes `true`.
   */
  select: (user: string, keep?: boolean) => string;
  /**
   * The `select` of the user's rows without the filters for a suspended scope
   * instance and a disabled membership row, plus a `disabled` boolean column:
   * what `suspended_in_for` and `disabled_in_for` read to tell a suspension
   * from a missing membership. The user's own suspension and expiry still
   * apply. Absent on a source that cannot tell.
   */
  selectSuspended?: (user: string) => string;
  /**
   * `true` when a disabled membership row voids the membership (the source
   * names `disabledAt` and keeps no keys for it).
   */
  readonly disables?: boolean;
  /** The `select` of member rows for one scope instance (`$1` scope, `$2` id). */
  list: (keep?: boolean) => string;
  /**
   * A suspended scope on the source keeps permissions: rows of its suspended
   * instances stay, with a `keep` column.
   */
  readonly keeps: boolean;
  /**
   * A text column holding `idp` for rows the identity provider owns; `''` when
   * every row is owned.
   */
  readonly managed?: string;
  /** Other tables the `select` reads (suspension tables). */
  readonly reads: readonly string[];
  /**
   * The roles table the role column references; a key change bumps every
   * holder's authorization version.
   */
  readonly through?: RoleKeys;
  /** Every roles table the role columns reference, `through` first. */
  readonly throughs: readonly RoleKeys[];
  /**
   * Every column that decides who holds which membership: user, scope, id,
   * `within`, role, `via` and expiry.
   */
  readonly columns: readonly string[];
  /**
   * For a single-scope source: its scope and the scopes whose ids each row
   * carries.
   */
  readonly scope?: string;
  readonly holds?: readonly string[];
  /** The source's entry in the hook manifest's `memberships`. */
  readonly manifest: SupabaseManifestMembership;
  /** What the ownership triggers count; absent on a source that is not a table. */
  readonly holders?: MembershipHolders;
  /**
   * The rows as plain columns, for Sync Streams and `powerSyncSource`; a source
   * without it does not sync.
   */
  readonly stream?: MembershipStream;
};

/**
 * One membership source as columns a Sync Streams query can filter on. Tables
 * are `schema.table`; a `through` table is qualified in the source's schema
 * when it names none.
 */
export type MembershipStream = {
  readonly table: string;
  /** The user id column, or the reference to the table that holds the user id. */
  readonly user: string | RoleThrough;
  /** The scope column, or the scope every row is a membership of. */
  readonly scope: { readonly column: string } | { readonly value: string };
  readonly id: string;
  /**
   * The role sources (the row holds every non-null key), or the fixed roles
   * every row holds.
   */
  readonly roles: RoleSpec | { readonly value: readonly string[] };
  /** The membership kind column, or the kind every row has. */
  readonly via?: { readonly column: string } | { readonly value: string };
  readonly expiresAt?: string;
  readonly disabledAt?: string;
  /**
   * A row may hold no role key: such a row is no membership, and a reader drops
   * it.
   */
  readonly nullableRoles: boolean;
  /**
   * The guard the source reads its roles table with: a tenant row named like a
   * declared role is no role.
   */
  readonly guard?: RoleGuard;
};

/**
 * The rows of a membership table, for the holder-count and transfer-only
 * triggers `permdock generate --only rls` puts on it. No suspension filter: a
 * suspended holder still holds the role.
 */
export type MembershipHolders = {
  /**
   * `<table>.<id column>%type`: the type of a variable `rows` compares the id
   * column with.
   */
  readonly idType: string;
  /**
   * The instance id of scope `scope` the PL/pgSQL record `row` holds, as text;
   * null on a row of another scope.
   */
  id: (scope: string, row: string) => string;
  /**
   * `select id, user_id, role, via, live` over the rows of scope `scope` in
   * `from` (default the table): one row per held role key, `live` false once
   * expired. `id` is an expression of `idType` the id column must equal.
   */
  rows: (
    scope: string,
    options?: { readonly id?: string; readonly from?: string },
  ) => string;
};

export type SqlMembershipSource = MembershipSource & {
  readonly sql: MembershipSql;
  /**
   * The same source with the role keys of tenant rows of `guard.table` named
   * like a declared role read as null.
   */
  readonly guarded?: (guard: RoleGuard) => SqlMembershipSource;
};

const ident = (name: string): string => quoteSqlIdent(name);
const literal = quoteSqlLiteral;

function isFixed(
  roles: MembershipJunctionOptions["roles"],
): roles is readonly string[] {
  return Array.isArray(roles);
}

/**
 * A role column of the membership table, aliased `m`; a `through` column joins
 * its roles table as `mk`.
 */
function memberRole(
  role: RoleSpec,
  table: string,
  label: string,
  guard: RoleGuard | undefined,
): RoleColumn {
  return roleColumn(role, qualifySqlTable(table), "m", {
    label,
    indent: "",
    composite: true,
    ...(guard === undefined ? {} : { guard }),
  });
}

/**
 * The user of the membership table, aliased `m`; a `through` user joins its
 * table as `mu`.
 */
function memberUser(
  user: string | RoleThrough,
  table: string,
  label: string,
): { readonly column: RoleColumn; readonly sql: string } {
  const column = roleColumn(user, qualifySqlTable(table), "m", {
    label,
    indent: "",
    joined: "mu",
    example: "{ contact_profile_id: 'id' }",
  });
  return {
    column,
    sql:
      column.through === undefined
        ? col(column.column)
        : `mu.${ident(column.through.key)}`,
  };
}

/** `through` tables qualified in the schema of `table`. */
function throughIn(through: RoleThrough, table: string): RoleThrough {
  const schema = qualifySqlTable(table).split(".")[0] ?? "public";
  return {
    ...through,
    through: through.through.includes(".")
      ? through.through
      : `${schema}.${through.through}`,
  };
}

function qualifiedThrough(source: RoleSource, table: string): RoleSource {
  return typeof source === "string" || "map" in source
    ? source
    : throughIn(source, table);
}

function streamUser(
  user: string | RoleThrough,
  table: string,
): string | RoleThrough {
  return typeof user === "string" ? user : throughIn(user, table);
}

function isSourceList(role: RoleSpec): role is readonly RoleSource[] {
  return Array.isArray(role);
}

function streamRoles(role: RoleSpec, table: string): RoleSpec {
  return isSourceList(role)
    ? role.map((source) => qualifiedThrough(source, table))
    : qualifiedThrough(role, table);
}

function roleAgg(role: RoleColumn): string {
  // A null key is no role: a member who holds only custom roles has a null role column.
  return `jsonb_agg(distinct ${role.sql} order by ${role.sql}) filter (where ${role.sql} is not null)`;
}

const rowsOf = sqlRows;

function strings(value: unknown): readonly string[] {
  return Array.isArray(value)
    ? value.filter(
        (item): item is string => typeof item === "string" && item !== "",
      )
    : [];
}

function membershipOf(row: Record<string, unknown>): Membership | undefined {
  const roles = strings(row["roles"]);
  if (typeof row["scope"] !== "string" || typeof row["id"] !== "string") {
    return undefined;
  }
  if (roles.length === 0) {
    return undefined;
  }
  const rawWithin = row["within"];
  const within = isRecord(rawWithin)
    ? Object.fromEntries(
        Object.entries(rawWithin).filter(
          (entry): entry is [string, string] => typeof entry[1] === "string",
        ),
      )
    : undefined;
  const expires =
    typeof row["expires_at"] === "number"
      ? row["expires_at"]
      : typeof row["expires_at"] === "string" && row["expires_at"] !== ""
        ? Number(row["expires_at"])
        : undefined;
  const seats = strings(row["seats"]);
  const keep = row["keep"];
  if (
    keep !== null &&
    keep !== undefined &&
    (!Array.isArray(keep) ||
      !keep.every((key) => typeof key === "string" && key !== ""))
  ) {
    return undefined;
  }
  return compact<Membership>({
    scope: row["scope"],
    id: row["id"],
    within:
      within === undefined || Object.keys(within).length === 0
        ? undefined
        : within,
    roles: [...roles].toSorted(),
    via: typeof row["via"] === "string" ? row["via"] : undefined,
    expiresAt: Number.isFinite(expires) ? expires : undefined,
    grantedBy:
      typeof row["granted_by"] === "string" && row["granted_by"] !== ""
        ? row["granted_by"]
        : undefined,
    reason:
      typeof row["reason"] === "string" && row["reason"] !== ""
        ? row["reason"]
        : undefined,
    member:
      typeof row["member_group"] === "string" && row["member_group"] !== ""
        ? { group: row["member_group"] }
        : undefined,
    managedBy: row["managed_by"] === "idp" ? "idp" : undefined,
    entitlements: seats.length === 0 ? undefined : seats,
    keep: keep === null || keep === undefined ? undefined : strings(keep),
    x: row["x"] === null ? undefined : readAppData(undefined, row["x"]),
  });
}

async function attachPlans(
  memberships: Membership[],
  plans: MembershipPlansOption | undefined,
  run: (
    text: string,
    values: readonly unknown[],
  ) => Promise<readonly Record<string, unknown>[]>,
): Promise<Membership[]> {
  if (plans === undefined || memberships.length === 0) {
    return memberships;
  }
  const tenantIds = [
    ...new Set(
      memberships.flatMap((membership) =>
        "scope" in membership && membership.within === undefined
          ? [membership.id]
          : [],
      ),
    ),
  ];
  if (tenantIds.length === 0) {
    return memberships;
  }
  const table = quoteQualifiedTable(qualifySqlTable(plans.table));
  const tenantCol = quoteSqlIdent(plans.tenant);
  const planCol = quoteSqlIdent(plans.plan);
  const expiry =
    plans.expiresAt === undefined
      ? ""
      : ` and (${quoteSqlIdent(plans.expiresAt)} is null or ${quoteSqlIdent(plans.expiresAt)} > now())`;
  const rows = await run(
    `select ${tenantCol}::text as tenant_id, ${planCol}::text as plan from ${table} where ${tenantCol}::text = any($1::text[])${expiry}`,
    [tenantIds],
  );
  const byTenant = new Map<string, string[]>();
  for (const row of rows) {
    const tid = row["tenant_id"];
    const plan = row["plan"];
    if (typeof tid === "string" && typeof plan === "string" && plan !== "") {
      const list = byTenant.get(tid) ?? [];
      if (!list.includes(plan)) {
        list.push(plan);
      }
      byTenant.set(tid, list);
    }
  }
  return memberships.map((membership) => {
    if (
      !("scope" in membership) ||
      membership.within !== undefined ||
      membership.id === undefined
    ) {
      return membership;
    }
    const found = byTenant.get(membership.id);
    if (found === undefined || found.length === 0) {
      return membership;
    }
    const merged = [...new Set([...(membership.plans ?? []), ...found])];
    return { ...membership, plans: merged };
  });
}

function sourceOf(
  sql: MembershipSql,
  query: SqlQuery | undefined,
  plans?: MembershipPlansOption,
): SqlMembershipSource {
  const run = async (
    text: string,
    values: readonly unknown[],
  ): Promise<readonly Record<string, unknown>[]> => {
    if (query === undefined) {
      throw new TypeError(
        `PermDock: the ${sql.table} membership source needs query to resolve memberships`,
      );
    }
    return rowsOf(await query(text, values));
  };
  return {
    sql,
    async membershipsFor(principal): Promise<Membership[]> {
      const rows = await run(sql.select("$1"), [principal.id]);
      const parsed = rows.flatMap((row) => {
        const membership = membershipOf(row);
        return membership === undefined ? [] : [membership];
      });
      return attachPlans(parsed, plans, run);
    },
    async list(scope): Promise<MemberEntry[]> {
      const rows = await run(sql.list(), [scope.scope, scope.id]);
      return rows.flatMap((row): MemberEntry[] => {
        const membership = membershipOf(row);
        return membership === undefined || typeof row["user_id"] !== "string"
          ? []
          : [{ principal: { id: row["user_id"] }, membership }];
      });
    },
  };
}

/** The part of `@supabase/server`'s `PostgresApi` a `SqlQuery` needs. */
export type SupabasePostgres = {
  readonly queryRaw: (
    text: string,
    params?: unknown[],
  ) => Promise<readonly Record<string, unknown>[]>;
};

/**
 * `ctx.postgres` (from `withPostgresClient`) or `ctx.postgresAdmin` as a
 * `SqlQuery` for `tableMembershipSource`, `junctionMembershipSource` and
 * `supabaseApprovalStore`. `ctx.postgres` runs as the caller under RLS, so the
 * membership tables must be readable by `authenticated`; `ctx.postgresAdmin`
 * bypasses RLS.
 */
function optionalColumn(name: string | undefined, cast: string): string {
  return name === undefined ? `null::${cast}` : `${col(name)}::${cast}`;
}

export function supabasePostgresQuery(postgres: SupabasePostgres): SqlQuery {
  return (text, values) => postgres.queryRaw(text, [...values]);
}

/**
 * Memberships from one table holding every scope: a row per user, scope,
 * instance and role (`user_id, scope, scope_id, role`), with optional `within`,
 * `via`, expiry, owner and seat columns. Rows of the same instance merge into
 * one membership.
 */
export function tableMembershipSource(
  options: MembershipTableOptions,
): SqlMembershipSource {
  return tableSource(options, undefined);
}

function tableSource(
  options: MembershipTableOptions,
  guard: RoleGuard | undefined,
): SqlMembershipSource {
  const c = options.columns ?? {};
  const scope = `${col(c.scope ?? "scope")}::text`;
  const id = `${col(c.id ?? "scope_id")}::text`;
  const within = c.within === undefined ? "null::jsonb" : col(c.within);
  const user = memberUser(
    c.user ?? "user_id",
    options.table,
    "tableMembershipSource columns.user",
  );
  const role = memberRole(
    c.role ?? "role",
    options.table,
    "tableMembershipSource columns.role",
    guard,
  );
  const shape: Shape = {
    table: options.table,
    join: `${user.column.join}${role.join}`,
    through: role.through,
    throughs: role.throughs,
    user: user.column.column,
    userSql: user.sql,
    userThrough: user.column.through,
    scope,
    id,
    within,
    roles: roleAgg(role),
    via: optionalColumn(c.via, "text"),
    expiresAt: c.expiresAt,
    disabledAt: c.disabledAt,
    grantedBy: optionalColumn(c.grantedBy, "text"),
    reason: optionalColumn(c.reason, "text"),
    memberGroup: optionalColumn(c.group, "text"),
    managed: optionalColumn(c.managedBy, "text"),
    managedColumn: c.managedBy,
    seats: c.seats === undefined ? "null::jsonb" : `to_jsonb(${col(c.seats)})`,
    x: c.x,
    idOf: (name) =>
      `coalesce(case when ${scope} = ${literal(name)} then ${id} end${c.within === undefined ? "" : `, ${within} ->> ${literal(name)}`})`,
    idColumn: c.id ?? "scope_id",
    holds: (name, alias) =>
      `${alias}.${ident(c.scope ?? "scope")}::text = ${literal(name)}`,
    roleKey: role.sql,
    roleJoin: "",
    groupBy: [
      scope,
      id,
      ...(c.within === undefined ? [] : [within]),
      ...[
        c.via,
        c.expiresAt,
        c.grantedBy,
        c.reason,
        c.group,
        c.managedBy,
        c.seats,
        c.x,
      ]
        .filter((name): name is string => name !== undefined)
        .map(col),
    ],
    suspension: options.suspension,
    columns: [
      user.column.column,
      c.scope ?? "scope",
      c.id ?? "scope_id",
      ...role.columns,
      ...[c.within, c.via, c.expiresAt, c.disabledAt].filter(
        (name): name is string => name !== undefined,
      ),
    ],
    manifest: compact<Shape["manifest"]>({
      user: columnManifest(user.column),
      scope: { column: c.scope ?? "scope" },
      id: { column: c.id ?? "scope_id" },
      role: roleManifest(role),
      within: c.within === undefined ? undefined : { column: c.within },
      via: c.via === undefined ? undefined : { column: c.via },
      expiresAt:
        c.expiresAt === undefined ? undefined : { column: c.expiresAt },
      disabledAt:
        c.disabledAt === undefined ? undefined : { column: c.disabledAt },
    }),
  };
  const stream = compact<MembershipStream>({
    table: qualifySqlTable(options.table),
    user: streamUser(c.user ?? "user_id", options.table),
    scope: { column: c.scope ?? "scope" },
    id: c.id ?? "scope_id",
    roles: streamRoles(c.role ?? "role", options.table),
    via: c.via === undefined ? undefined : { column: c.via },
    expiresAt: c.expiresAt,
    disabledAt: c.disabledAt,
    nullableRoles: true,
    guard,
  });
  return {
    ...sourceOf({ ...sqlOf(shape), stream }, options.query, options.plans),
    guarded: (next) => tableSource(options, next),
  };
}

/**
 * Memberships from a table of one scope (`customer_contacts`): every row is a
 * membership of `scope`, with roles from a column or fixed (`['contact']`), a
 * fixed `via`, and ancestor ids from `within` columns.
 */
export function junctionMembershipSource(
  options: MembershipJunctionOptions,
): SqlMembershipSource {
  return junctionSource(options, undefined);
}

function junctionSource(
  options: MembershipJunctionOptions,
  guard: RoleGuard | undefined,
): SqlMembershipSource {
  if (!/^[a-z][a-z0-9_]*$/u.test(options.scope)) {
    throw new TypeError(`PermDock: unsafe scope name '${options.scope}'`);
  }
  const idColumn = options.id ?? `${options.scope}_id`;
  const withinEntries = Object.entries(options.within ?? {});
  const roles = options.roles;
  const fixed = isFixed(roles) ? roles : undefined;
  if (fixed?.length === 0) {
    throw new TypeError(
      "PermDock: junctionMembershipSource needs at least one role",
    );
  }
  const role = isFixed(roles)
    ? undefined
    : memberRole(
        typeof roles === "object" && "sources" in roles ? roles.sources : roles,
        options.table,
        "junctionMembershipSource roles",
        guard,
      );
  const user = memberUser(
    options.user ?? "user_id",
    options.table,
    "junctionMembershipSource user",
  );
  const managedColumn =
    options.managedBy === undefined
      ? undefined
      : options.managedBy === "idp"
        ? ""
        : options.managedBy.column;
  const groupColumn =
    options.group === undefined || typeof options.group === "string"
      ? undefined
      : options.group.column;
  const shape: Shape = {
    table: options.table,
    join: `${user.column.join}${role?.join ?? ""}`,
    through: role?.through,
    throughs: role?.throughs ?? [],
    user: user.column.column,
    userSql: user.sql,
    userThrough: user.column.through,
    scope: `${literal(options.scope)}::text`,
    id: `${col(idColumn)}::text`,
    within:
      withinEntries.length === 0
        ? "null::jsonb"
        : `jsonb_build_object(${withinEntries.map(([name, column]) => `${literal(name)}, ${col(column)}::text`).join(", ")})`,
    roles:
      role === undefined
        ? `jsonb_build_array(${(fixed ?? []).map(literal).join(", ")})`
        : roleAgg(role),
    via:
      options.via === undefined
        ? "null::text"
        : `${literal(options.via)}::text`,
    expiresAt: options.expiresAt,
    disabledAt: options.disabledAt,
    grantedBy:
      options.grantedBy === undefined
        ? "null::text"
        : `${col(options.grantedBy)}::text`,
    reason:
      options.reason === undefined
        ? "null::text"
        : `${col(options.reason)}::text`,
    memberGroup:
      options.group === undefined
        ? "null::text"
        : typeof options.group === "string"
          ? `${literal(options.group)}::text`
          : `${col(options.group.column)}::text`,
    managed:
      managedColumn === undefined
        ? "null::text"
        : managedColumn === ""
          ? `'idp'::text`
          : `${col(managedColumn)}::text`,
    managedColumn,
    seats:
      options.seats === undefined
        ? "null::jsonb"
        : `to_jsonb(${col(options.seats)})`,
    x: options.x,
    idColumn,
    holds: (name) => (name === options.scope ? "true" : undefined),
    roleKey: role === undefined ? "mf.role" : role.sql,
    roleJoin:
      role === undefined
        ? ` cross join lateral unnest(array[${(fixed ?? []).map(literal).join(", ")}]::text[]) mf(role)`
        : "",
    idOf: (name) => {
      if (name === options.scope) {
        return `${col(idColumn)}::text`;
      }
      const column = options.within?.[name];
      return column === undefined ? undefined : `${col(column)}::text`;
    },
    groupBy: [
      col(idColumn),
      ...withinEntries.map(([, column]) => col(column)),
      ...[
        options.expiresAt,
        options.grantedBy,
        options.reason,
        groupColumn,
        managedColumn === "" ? undefined : managedColumn,
        options.seats,
        options.x,
      ]
        .filter((name): name is string => name !== undefined)
        .map(col),
    ],
    suspension: options.suspension,
    columns: [
      user.column.column,
      idColumn,
      ...withinEntries.map(([, column]) => column),
      ...(role?.columns ?? []),
      ...[options.expiresAt, options.disabledAt].filter(
        (name): name is string => name !== undefined,
      ),
    ],
    manifest: compact<Shape["manifest"]>({
      user: columnManifest(user.column),
      scope: { value: options.scope },
      id: { column: idColumn },
      role:
        role === undefined ? { value: [...(fixed ?? [])] } : roleManifest(role),
      within:
        withinEntries.length === 0
          ? undefined
          : { columns: Object.fromEntries(withinEntries) },
      via: options.via === undefined ? undefined : { value: options.via },
      expiresAt:
        options.expiresAt === undefined
          ? undefined
          : { column: options.expiresAt },
      disabledAt:
        options.disabledAt === undefined
          ? undefined
          : { column: options.disabledAt },
    }),
  };
  const sql = sqlOf(shape);
  const stream = compact<MembershipStream>({
    table: qualifySqlTable(options.table),
    user: streamUser(options.user ?? "user_id", options.table),
    scope: { value: options.scope },
    id: idColumn,
    roles:
      fixed === undefined
        ? streamRoles(
            typeof roles === "object" && "sources" in roles
              ? roles.sources
              : roles,
            options.table,
          )
        : { value: [...fixed] },
    via: options.via === undefined ? undefined : { value: options.via },
    expiresAt: options.expiresAt,
    disabledAt: options.disabledAt,
    nullableRoles: fixed === undefined,
    guard,
  });
  const source = sourceOf(
    {
      ...sql,
      stream,
      scope: options.scope,
      holds: [options.scope, ...withinEntries.map(([name]) => name)],
      list: (keep = sql.keeps) =>
        selectOf(
          shape,
          filters(
            shape,
            `$1::text = ${literal(options.scope)} and ${col(idColumn)}::text = $2::text`,
          ),
          true,
          keep,
        ),
    },
    options.query,
    options.plans,
  );
  return { ...source, guarded: (next) => junctionSource(options, next) };
}

export const AUTHZ_VERSION_TABLE = "permdock_authz_version";

/**
 * The default schema of everything PermDock generates: helpers, seeds, the RBAC
 * scaffold, the hook and the version table. Keep it out of the Data API's
 * exposed schemas, so the `security definer` functions are not RPCs.
 */
export const PERMDOCK_SCHEMA = "permdock";

/**
 * Where `supabase.hook.api` puts the PostgREST wrappers, and the prefix of
 * their names.
 */
export const HOOK_API_SCHEMA = "public";
const HOOK_API_PREFIX = "permdock_";

/** The wrapper function names of `supabase.hook.api` for `prefix`. */
export function hookApiNames(prefix: string = HOOK_API_PREFIX): {
  readonly subjectFor: string;
  readonly membersOf: string;
  readonly authzVersionFor: string;
  readonly rolesVersionFor: string;
  readonly versionsFor: string;
} {
  return {
    subjectFor: `${prefix}subject_for`,
    membersOf: `${prefix}members_of`,
    authzVersionFor: `${prefix}authz_version_for`,
    rolesVersionFor: `${prefix}custom_roles_version_for`,
    versionsFor: `${prefix}authz_versions_for`,
  };
}

export { supabaseMembershipsBudget, supabaseTenantClaim } from "./budget.ts";

/**
 * Reads the authorization version the generated token hook keeps in
 * `<schema>.permdock_authz_version`: pass it to `claimsFirst(sources, { version
 * })`.
 */
export function authzVersion(options: {
  readonly query: SqlQuery;
  readonly schema?: string;
}): NonNullable<MembershipSource["version"]> {
  const table = quoteQualifiedTable(
    `${options.schema ?? PERMDOCK_SCHEMA}.${AUTHZ_VERSION_TABLE}`,
  );
  return async (principal) => {
    const rows = rowsOf(
      await options.query(`select version from ${table} where user_id = $1`, [
        principal.id,
      ]),
    );
    const value = rows[0]?.["version"];
    const version =
      typeof value === "number"
        ? value
        : value === undefined
          ? 0
          : Number(value);
    return Number.isFinite(version) ? version : undefined;
  };
}
