import type {
  RlsCondition,
  RlsConditions,
  RlsIdSet,
  RlsSqlOptions,
  RlsUser,
} from "./conditions.ts";
import type {
  RlsCommand,
  RlsRowOf,
  RlsTableName,
  UntypedDatabase,
} from "./types.ts";

import { quoteSqlLiteral } from "../core/sql.ts";
import {
  isRlsCondition,
  rlsConditions,
  rlsIdent,
  roleSql,
} from "./conditions.ts";

/** One policy as plain JSON: what it says and the SQL that creates it. */
export type RlsPolicy = {
  readonly name: string;
  readonly schema: string;
  readonly table: string;
  readonly command: RlsCommand;
  readonly as: "permissive" | "restrictive";
  readonly to: readonly string[];
  /** The `using` expression, without its parentheses. */
  readonly using?: string;
  /** The `with check` expression, without its parentheses. */
  readonly check?: string;
  /** `create policy …;`, preceded by `drop policy if exists …;` with `drop`. */
  readonly sql: string;
};

type Clause<Row> = (row: RlsConditions<Row>) => RlsCondition;

type Common = {
  /** At most 63 bytes, the Postgres identifier limit. */
  readonly name: string;
  readonly as?: "permissive" | "restrictive";
  /** Roles the policy applies to; `["authenticated"]` by default. */
  readonly to?: readonly string[];
};

/**
 * The clauses each command takes: `select` and `delete` read existing rows
 * (`using`), `insert` checks the new row (`check`), `update` needs both so an
 * update cannot move a row out of reach, and `all` needs `using`.
 */
export type RlsPolicyInput<Row> = Common &
  (
    | {
        readonly command: "select" | "delete";
        readonly using: Clause<Row>;
        readonly check?: never;
      }
    | {
        readonly command: "insert";
        readonly using?: never;
        readonly check: Clause<Row>;
      }
    | {
        readonly command: "update";
        readonly using: Clause<Row>;
        readonly check: Clause<Row>;
      }
    | {
        readonly command: "all";
        readonly using: Clause<Row>;
        readonly check?: Clause<Row>;
      }
  );

export type RlsPoliciesOptions = {
  /** The schema of PermDock's helpers, `permdock` by default. */
  readonly helpers?: string;
  /** The scope `permitted` and `member` call, `tenant` by default. */
  readonly scope?: string;
  /**
   * `auth` (default) reads `(select auth.uid())`; `permdock` reads `(select
   * <helpers>.permdock_user_id())`, which also answers for a tenant service
   * key.
   */
  readonly user?: RlsUser;
  /**
   * `array` (default) writes `col = any(array(select
   * permitted_<scope>_ids(k)))`; `id-array` writes `col = any((select
   * permitted_<scope>_id_array(k))::<idType>[])`, which needs the set helpers.
   */
  readonly idSet?: RlsIdSet;
  /**
   * The scope id type `id-array` casts the helper's array to: `uuid` (the
   * default) or the type in `rls.scopeTypes`.
   */
  readonly idType?: string;
  /** Prefix each policy with `drop policy if exists`, for a migration. */
  readonly drop?: boolean;
};

declare const DATABASE: unique symbol;

/**
 * The builder for one database: `policy` writes one policy, the presets write
 * the policies of a common rule, `sql` joins them into one script.
 */
export type RlsPolicies<DB> = {
  /** Type-only: carries `DB` so the presets infer it from the builder. */
  readonly [DATABASE]?: DB;
  readonly policy: <T extends RlsTableName<NoInfer<DB>>>(
    table: T,
    input: RlsPolicyInput<RlsRowOf<NoInfer<DB>, T>>,
  ) => RlsPolicy;
  readonly sql: (policies: readonly RlsPolicy[]) => string;
  /** The options the builder resolved, for the presets. */
  readonly options: RlsSqlOptions & { readonly drop: boolean };
};

const COMMANDS: ReadonlySet<string> = new Set([
  "select",
  "insert",
  "update",
  "delete",
  "all",
]);

const MAX_NAME_BYTES = 63;

/** `schema.table`, split on the first dot. */
export function splitTable(table: string): {
  readonly schema: string;
  readonly table: string;
} {
  const dot = table.indexOf(".");
  if (dot <= 0 || dot === table.length - 1) {
    throw new TypeError(
      `PermDock: table '${table}' must name its schema, as in public.${table}`,
    );
  }
  return { schema: table.slice(0, dot), table: table.slice(dot + 1) };
}

function clauseSql<Row>(
  clause: Clause<Row> | undefined,
  row: RlsConditions<Row>,
  label: string,
): string | undefined {
  if (clause === undefined) {
    return undefined;
  }
  const made = clause(row);
  if (!isRlsCondition(made)) {
    throw new TypeError(
      `PermDock: ${label} must return a condition the builder made, not SQL text`,
    );
  }
  return made.sql;
}

function checkClauses(
  name: string,
  command: RlsCommand,
  using: string | undefined,
  check: string | undefined,
): void {
  const fail = (message: string): never => {
    throw new TypeError(`PermDock: policy ${name}: ${message}`);
  };
  switch (command) {
    case "select":
    case "delete":
      if (check !== undefined) {
        fail(`${command} takes no check; Postgres reads only using`);
      }
      if (using === undefined) {
        fail(`${command} needs using; without it the policy grants nothing`);
      }
      return;
    case "insert":
      if (using !== undefined) {
        fail("insert takes no using; Postgres reads only check");
      }
      if (check === undefined) {
        fail("insert needs check; without it the policy grants nothing");
      }
      return;
    case "update":
      if (using === undefined || check === undefined) {
        fail(
          "update needs using and check, so an update cannot move a row out of what the user may write",
        );
      }
      return;
    case "all":
      if (using === undefined) {
        fail("all needs using; without it the policy grants nothing");
      }
      return;
    default: {
      const unknown: never = command;
      fail(`unknown command ${String(unknown)}`);
    }
  }
}

function checkName(name: string): void {
  if (typeof name !== "string" || name === "") {
    throw new TypeError("PermDock: a policy needs a name");
  }
  if (new TextEncoder().encode(name).length > MAX_NAME_BYTES) {
    throw new TypeError(
      `PermDock: policy name '${name}' is over ${String(MAX_NAME_BYTES)} bytes, and Postgres would cut it short`,
    );
  }
}

/** The `create policy` statement, in the layout the RLS generator writes. */
function policySql(policy: Omit<RlsPolicy, "sql">, drop: boolean): string {
  const name = rlsIdent(policy.name, "policy name");
  const on = `${rlsIdent(policy.schema, "schema")}.${rlsIdent(policy.table, "table")}`;
  const lines = [
    ...(drop ? [`drop policy if exists ${name} on ${on};`] : []),
    `create policy ${name} on ${on}`,
    `  as ${policy.as}`,
    `  for ${policy.command}`,
    `  to ${policy.to.map(roleSql).join(", ")}`,
    ...(policy.using === undefined ? [] : [`  using (${policy.using})`]),
    ...(policy.check === undefined ? [] : [`  with check (${policy.check})`]),
  ];
  return `${lines.join("\n")};`;
}

/** Builds one policy from a table, its clauses and the builder's options. */
export function buildPolicy<Row>(
  options: RlsSqlOptions & { readonly drop: boolean },
  table: string,
  input: RlsPolicyInput<Row>,
): RlsPolicy {
  checkName(input.name);
  if (!COMMANDS.has(input.command)) {
    throw new TypeError(
      `PermDock: policy ${input.name}: unknown command ${input.command}`,
    );
  }
  const to = input.to ?? ["authenticated"];
  if (to.length === 0) {
    throw new TypeError(
      `PermDock: policy ${input.name}: to needs at least one role`,
    );
  }
  for (const role of to) {
    roleSql(role);
  }
  const as = input.as ?? "permissive";
  if (as !== "permissive" && as !== "restrictive") {
    throw new TypeError(
      `PermDock: policy ${input.name}: as is permissive or restrictive`,
    );
  }
  const row = rlsConditions<Row>(options);
  const using = clauseSql(input.using, row, "using");
  const check = clauseSql(input.check, row, "check");
  checkClauses(input.name, input.command, using, check);
  const target = splitTable(table);
  const policy = {
    name: input.name,
    schema: target.schema,
    table: target.table,
    command: input.command,
    as,
    to: Object.freeze([...to]),
    ...(using === undefined ? {} : { using }),
    ...(check === undefined ? {} : { check }),
  };
  return Object.freeze({ ...policy, sql: policySql(policy, options.drop) });
}

/** Several policies as one script, refusing two with one name on one table. */
function policiesSql(policies: readonly RlsPolicy[]): string {
  const seen = new Set<string>();
  for (const policy of policies) {
    const key = `${policy.schema}.${policy.table}.${policy.name}`;
    if (seen.has(key)) {
      throw new TypeError(
        `PermDock: two policies are named ${quoteSqlLiteral(policy.name)} on ${policy.schema}.${policy.table}`,
      );
    }
    seen.add(key);
  }
  return `${policies.map((policy) => policy.sql).join("\n\n")}\n`;
}

/** A built-in type name: `uuid`, `text`, `bigint`, `integer`. */
const ID_TYPE = /^[a-z][a-z0-9_]*$/u;

/**
 * The policy builder for `DB`, the type `supabase gen types` writes. Table and
 * column names are checked against it; without it every name is a string.
 */
export function rlsPolicies<DB = UntypedDatabase>(
  options: RlsPoliciesOptions = {},
): RlsPolicies<DB> {
  const resolved = Object.freeze({
    helpers: options.helpers ?? "permdock",
    scope: options.scope ?? "tenant",
    user: options.user ?? "auth",
    idSet: options.idSet ?? "array",
    idType: options.idType ?? "uuid",
    drop: options.drop ?? false,
  });
  rlsIdent(resolved.helpers, "helpers schema");
  if (!ID_TYPE.test(resolved.idType)) {
    throw new TypeError(
      `PermDock: rlsPolicies idType must be a type name, got ${JSON.stringify(resolved.idType)}`,
    );
  }
  return Object.freeze({
    options: resolved,
    policy: <T extends RlsTableName<DB>>(
      table: T,
      input: RlsPolicyInput<RlsRowOf<DB, T>>,
    ) => buildPolicy(resolved, table, input),
    sql: policiesSql,
  });
}
