import type { Permission } from "../core/permission-types.ts";
import type { RlsColumn, RlsValue } from "./types.ts";

/**
 * A single-quoted literal with embedded quotes doubled. The same rule as
 * `quoteSqlLiteral` in core, restated so this entry shares no chunk with core:
 * a shared chunk added about 90 bytes gzip to every other entry.
 */
export function quoteSqlLiteral(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

/** A double-quoted identifier with embedded quotes doubled. */
function escapeSqlIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

const CONDITION: unique symbol = Symbol("permdock.rls.condition");

/**
 * One SQL boolean expression the builder wrote. Only the functions of
 * `RlsConditions` make one, so a policy never carries text the caller typed.
 */
export type RlsCondition = { readonly [CONDITION]: true; readonly sql: string };

/** How a tenant helper call is written; both forms plan as an index condition. */
export type RlsIdSet = "array" | "id-array";

/** Where the signed-in user's id comes from. */
export type RlsUser = "auth" | "permdock";

/** What the condition functions need to know about the database. */
export type RlsSqlOptions = {
  /** The schema of PermDock's helpers. */
  readonly helpers: string;
  /** The scope `permitted` and `member` use when the call names none. */
  readonly scope: string;
  readonly user: RlsUser;
  readonly idSet: RlsIdSet;
};

export type RlsGrantOptions = {
  /** The scope whose helper answers; defaults to the builder's `scope`. */
  readonly scope?: string;
  /** The `#n` grant key of a conditional allow, as `rls generate` seeds it. */
  readonly grant?: number;
};

/**
 * The conditions of one table, typed by its row: each column name must exist
 * and each value must have the column's type.
 */
export type RlsConditions<Row> = {
  readonly eq: <K extends RlsColumn<Row>>(
    column: K,
    value: RlsValue<Row[K]>,
  ) => RlsCondition;
  readonly neq: <K extends RlsColumn<Row>>(
    column: K,
    value: RlsValue<Row[K]>,
  ) => RlsCondition;
  readonly gt: <K extends RlsColumn<Row>>(
    column: K,
    value: RlsValue<Row[K]>,
  ) => RlsCondition;
  readonly gte: <K extends RlsColumn<Row>>(
    column: K,
    value: RlsValue<Row[K]>,
  ) => RlsCondition;
  readonly lt: <K extends RlsColumn<Row>>(
    column: K,
    value: RlsValue<Row[K]>,
  ) => RlsCondition;
  readonly lte: <K extends RlsColumn<Row>>(
    column: K,
    value: RlsValue<Row[K]>,
  ) => RlsCondition;
  /** `column in (v1, v2, …)`, a list of literals; never a subquery. */
  readonly oneOf: <K extends RlsColumn<Row>>(
    column: K,
    values: readonly RlsValue<Row[K]>[],
  ) => RlsCondition;
  readonly isNull: (column: RlsColumn<Row>) => RlsCondition;
  readonly isNotNull: (column: RlsColumn<Row>) => RlsCondition;
  /** `column = (select auth.uid())`: the row belongs to the signed-in user. */
  readonly isUser: (column: RlsColumn<Row>) => RlsCondition;
  /**
   * `column = any(array(select <helpers>.permitted_<scope>_ids('<key>')))`: the
   * row's scope is one where the caller holds `permission`.
   */
  readonly permitted: (
    column: RlsColumn<Row>,
    permission: Permission,
    options?: RlsGrantOptions,
  ) => RlsCondition;
  /** `column = any(array(select <helpers>.member_<scope>_ids()))`. */
  readonly member: (
    column: RlsColumn<Row>,
    options?: { readonly scope?: string },
  ) => RlsCondition;
  /** `(select <helpers>.permdock_has('<key>'))`: a global grant. */
  readonly has: (
    permission: Permission,
    options?: Pick<RlsGrantOptions, "grant">,
  ) => RlsCondition;
  readonly and: (...conditions: readonly RlsCondition[]) => RlsCondition;
  readonly or: (...conditions: readonly RlsCondition[]) => RlsCondition;
  readonly not: (condition: RlsCondition) => RlsCondition;
  /** `true`: every row, as a public read policy states it. */
  readonly always: () => RlsCondition;
};

const PLAIN = /^[a-z_][a-z0-9_]*$/u;
const SCOPE = /^[a-z][a-z0-9_]*$/u;

function condition(sql: string): RlsCondition {
  return Object.freeze({ [CONDITION]: true as const, sql });
}

/**
 * A condition from SQL another builder function wrote. Not exported from
 * `permdock/rls`, so caller text never becomes a condition.
 */
export function builtCondition(sql: string): RlsCondition {
  return condition(sql);
}

export function isRlsCondition(value: unknown): value is RlsCondition {
  return (
    typeof value === "object" &&
    value !== null &&
    CONDITION in value &&
    value[CONDITION] === true
  );
}

/** A schema, table or column name, double-quoted with embedded quotes doubled. */
export function rlsIdent(name: string, what: string): string {
  if (name === "" || name.includes("\0")) {
    throw new TypeError(`PermDock: ${what} must be a non-empty name`);
  }
  return escapeSqlIdent(name);
}

/** The helpers' schema, quoted, followed by a bare helper name. */
function helper(options: RlsSqlOptions, name: string): string {
  return `${rlsIdent(options.helpers, "helpers schema")}.${name}`;
}

function scopeName(scope: string): string {
  if (!SCOPE.test(scope)) {
    throw new TypeError(
      `PermDock: scope '${scope}' is not a lower snake_case name, so it names no helper`,
    );
  }
  return scope;
}

function literal(value: unknown): string {
  if (typeof value === "string") {
    return quoteSqlLiteral(value);
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`PermDock: ${String(value)} is not a SQL number`);
    }
    return String(value);
  }
  throw new TypeError(
    value === null || value === undefined
      ? "PermDock: compare with null through isNull or isNotNull; = null is never true"
      : `PermDock: a ${typeof value} is not a SQL literal`,
  );
}

/**
 * A grant key as the seeds write it: the permission key, `#n` for a conditional
 * allow.
 */
function grantKey(permission: Permission, grant: number | undefined): string {
  if (typeof permission?.key !== "string" || permission.key === "") {
    throw new TypeError("PermDock: permitted and has take a Permission");
  }
  if (grant === undefined) {
    return permission.key;
  }
  if (!Number.isInteger(grant) || grant < 1) {
    throw new TypeError(`PermDock: grant must be a positive integer`);
  }
  return `${permission.key}#${String(grant)}`;
}

/** The signed-in user's id, once per statement. */
export function userSql(options: RlsSqlOptions): string {
  switch (options.user) {
    case "auth":
      return "(select auth.uid())";
    case "permdock":
      return `(select ${helper(options, "permdock_user_id")}())`;
    default: {
      const unknown: never = options.user;
      throw new TypeError(`PermDock: unknown user source ${String(unknown)}`);
    }
  }
}

/**
 * `<target> = any(...)` over `permitted_<scope>_ids(key)`. The array forms run
 * the helper once and let Postgres use an index on the column; `in (select
 * ...)` hashes the set and filters every row instead.
 */
export function permittedSql(
  options: RlsSqlOptions,
  target: string,
  permission: Permission,
  grant: RlsGrantOptions = {},
): string {
  const scope = scopeName(grant.scope ?? options.scope);
  const key = quoteSqlLiteral(grantKey(permission, grant.grant));
  switch (options.idSet) {
    case "array":
      return `${target} = any(array(select ${helper(options, `permitted_${scope}_ids`)}(${key})))`;
    case "id-array":
      return `${target} = any((select ${helper(options, `permitted_${scope}_id_array`)}(${key})))`;
    default: {
      const unknown: never = options.idSet;
      throw new TypeError(`PermDock: unknown idSet ${String(unknown)}`);
    }
  }
}

/**
 * `<text> = any(<ids as text>)`, for a key read out of a text such as a storage
 * path. The ids are cast, never the text, so a segment that is not an id
 * matches nothing instead of failing the cast.
 */
export function permittedTextSql(
  options: RlsSqlOptions,
  text: string,
  permission: Permission,
  grant: RlsGrantOptions = {},
): string {
  const scope = scopeName(grant.scope ?? options.scope);
  const key = quoteSqlLiteral(grantKey(permission, grant.grant));
  switch (options.idSet) {
    case "array":
      return `${text} = any(array(select i::text from ${helper(options, `permitted_${scope}_ids`)}(${key}) i))`;
    case "id-array":
      return `${text} = any((select ${helper(options, `permitted_${scope}_id_array`)}(${key})::text[]))`;
    default: {
      const unknown: never = options.idSet;
      throw new TypeError(`PermDock: unknown idSet ${String(unknown)}`);
    }
  }
}

/** `<target> = any(array(select member_<scope>_ids()))`. */
export function memberSql(
  options: RlsSqlOptions,
  target: string,
  scope: string | undefined,
): string {
  return `${target} = any(array(select ${helper(options, `member_${scopeName(scope ?? options.scope)}_ids`)}()))`;
}

function joined(
  operator: "and" | "or",
  conditions: readonly RlsCondition[],
): RlsCondition {
  if (conditions.length === 0) {
    throw new TypeError(`PermDock: ${operator} needs at least one condition`);
  }
  for (const item of conditions) {
    if (!isRlsCondition(item)) {
      throw new TypeError(
        `PermDock: ${operator} takes conditions the builder made, not SQL text`,
      );
    }
  }
  const [first] = conditions;
  if (conditions.length === 1 && first !== undefined) {
    return first;
  }
  return condition(
    conditions.map((item) => `(${item.sql})`).join(` ${operator} `),
  );
}

function column(name: string): string {
  return rlsIdent(name, "column");
}

function compare(
  operator: string,
): (name: string, value: unknown) => RlsCondition {
  return (name, value) =>
    condition(`${column(name)} ${operator} ${literal(value)}`);
}

/** The condition functions over one table, bound to the builder's options. */
export function rlsConditions<Row>(options: RlsSqlOptions): RlsConditions<Row> {
  return Object.freeze({
    eq: compare("="),
    neq: compare("<>"),
    gt: compare(">"),
    gte: compare(">="),
    lt: compare("<"),
    lte: compare("<="),
    oneOf: (name: string, values: readonly unknown[]) => {
      if (values.length === 0) {
        throw new TypeError(
          "PermDock: oneOf needs at least one value; an empty list matches no row",
        );
      }
      return condition(
        `${column(name)} in (${values.map(literal).join(", ")})`,
      );
    },
    isNull: (name: string) => condition(`${column(name)} is null`),
    isNotNull: (name: string) => condition(`${column(name)} is not null`),
    isUser: (name: string) =>
      condition(`${column(name)} = ${userSql(options)}`),
    permitted: (
      name: string,
      permission: Permission,
      grant?: RlsGrantOptions,
    ) => condition(permittedSql(options, column(name), permission, grant)),
    member: (name: string, scope?: { readonly scope?: string }) =>
      condition(memberSql(options, column(name), scope?.scope)),
    has: (permission: Permission, grant?: Pick<RlsGrantOptions, "grant">) =>
      condition(
        `(select ${helper(options, "permdock_has")}(${quoteSqlLiteral(grantKey(permission, grant?.grant))}))`,
      ),
    and: (...conditions: readonly RlsCondition[]) => joined("and", conditions),
    or: (...conditions: readonly RlsCondition[]) => joined("or", conditions),
    not: (item: RlsCondition) => {
      if (!isRlsCondition(item)) {
        throw new TypeError(
          "PermDock: not takes a condition the builder made, not SQL text",
        );
      }
      return condition(`not (${item.sql})`);
    },
    always: () => condition("true"),
  });
}

/** A bare role name Postgres knows without quotes; anything else is quoted. */
export function roleSql(role: string): string {
  if (role === "service_role") {
    throw new TypeError(
      "PermDock: service_role bypasses row level security; a policy for it grants nothing and PermDock never emits it",
    );
  }
  return PLAIN.test(role) &&
    (role === "public" || role === "anon" || role === "authenticated")
    ? role
    : rlsIdent(role, "role");
}
