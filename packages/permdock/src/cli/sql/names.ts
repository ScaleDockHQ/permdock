import type { GraphSql } from "../../conditions/graph-sql.ts";
import type { Scope } from "../../core/scopes.ts";
import type { RoleColumn } from "../../supabase/roles.ts";
import type { SqlMembershipSource } from "../../supabase/sources.ts";
import type {
  RlsDialect,
  RlsMembershipTable,
  RlsMemberships,
} from "../types.ts";
import type { RlsSqlContext } from "./context.ts";

import { scopeColumn, scopeMembershipTable } from "../../conditions/compile.ts";
import { rootScope, scopeChain } from "../../core/scopes.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { roleColumn } from "../../supabase/roles.ts";
import {
  SQL_HELPER_DEFS,
  scopeHelperName,
} from "../../supabase/sql-helpers.ts";
import { configError } from "../core/errors.ts";
import { CLI, quoteIdent, quoteLiteral } from "./quote.ts";
import { subjectIdSql } from "./subject.ts";

/** The closure table graph grants read. Part of the SQL contract. */
export const CLOSURE = { table: "permdock_closure" } as const;

/**
 * The snake_case SQL name of a resource or link (`chatThread` becomes
 * `chat_thread`), or `undefined` when it is not made of ASCII letters, digits
 * and underscores starting with a letter.
 */
export function graphSqlName(name: string): string | undefined {
  if (!/^[A-Za-z][A-Za-z0-9_]*$/u.test(name)) {
    return undefined;
  }
  return name
    .replaceAll(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .replaceAll(/([A-Z]+)([A-Z][a-z])/gu, "$1_$2")
    .toLowerCase();
}

function sqlNameOf(name: string, label: string): string {
  const sql = graphSqlName(name);
  if (sql === undefined) {
    throw configError(
      `PermDock CLI: ${label} is not a SQL name (letters, digits and underscores, starting with a letter), so the RLS generator cannot name its helper`,
    );
  }
  return sql;
}

/**
 * The helper returning the ids of `resource` the subject holds a relation on:
 * `permitted_<snake_case resource>_ids`.
 */
export function graphHelper(resource: string): string {
  return permittedIdsHelper(sqlNameOf(resource, `resource '${resource}'`));
}

/**
 * The helper returning the ids of `resource` whose relation window covered a
 * given instant: `permitted_<snake_case resource>_ids_at`.
 */
export function graphAtHelper(resource: string): string {
  return `${graphHelper(resource)}_at`;
}

/**
 * `permdock_read_<resource>`: the logged read path of a resource that declares
 * `audit: { reads: 'logged' }`.
 */
export function loggedReadFunction(resource: string): string {
  const name = `permdock_read_${sqlNameOf(resource, `resource '${resource}'`)}`;
  if (new TextEncoder().encode(name).length > 63) {
    throw configError(
      `PermDock CLI: ${name} is longer than 63 bytes; give the resource a shorter name`,
    );
  }
  return name;
}

export function inheritedRowsHelper(resource: string): string {
  return `permitted_${sqlNameOf(resource, `resource '${resource}'`)}_rows`;
}

/**
 * The helper returning the ids of `resource` whose `link` points into the ids
 * it is given.
 */
export function linkHelper(resource: string, link: string): string {
  return `permdock_link_${sqlNameOf(resource, `resource '${resource}'`)}_${sqlNameOf(link, `link '${link}' on ${resource}`)}`;
}

export function restrictedHelper(resource: string): string {
  return `permdock_restricted_${sqlNameOf(resource, `resource '${resource}'`)}`;
}

/**
 * Graph SQL parts as RLS text: values inline as literals, the subject from the
 * dialect's claim.
 */
export function graphSqlText(parts: GraphSql, ctx: RlsSqlContext): string {
  return parts
    .map((part) => {
      if ("text" in part) {
        return part.text;
      }
      if ("column" in part) {
        return quoteIdent(part.column);
      }
      if ("subject" in part) {
        return subjectIdSql(ctx);
      }
      return typeof part.value === "string"
        ? quoteLiteral(part.value)
        : String(part.value);
    })
    .join("");
}

/**
 * The role column of an `rls.memberships` table aliased `alias`; a `through`
 * column joins its roles table as `<alias>k`, after a newline and `indent`
 * (inline without one).
 */
export function memberRoleOf(
  table: RlsMembershipTable,
  alias = "m",
  indent?: string,
): RoleColumn {
  return roleColumn(table.role, qualifySqlTable(table.table), alias, {
    label: `rls.memberships ${table.table} role`,
    prefix: CLI,
    ...(indent === undefined ? {} : { indent }),
  });
}

/** The schema-qualified name of a table under `search_path = ''`. */
/** The helper returning the ids of scope `name` a grant key reaches. */
export function permittedIdsHelper(name: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(name)) {
    throw configError(`PermDock CLI: unsafe scope name '${name}'`);
  }
  return scopeHelperName(SQL_HELPER_DEFS.permittedIds, name);
}

/**
 * `permitted_<scope>_id_array(p_grant)`: the ids of a scope a grant key
 * reaches, as one array.
 */
export function idArrayHelper(name: string): string {
  return permittedIdsHelper(name).replace(/_ids$/u, "_id_array");
}

/**
 * `managed_<root>_ids(p_grant)`: the ids of the managed root scope reachable
 * through a managing scope's grants.
 */
export function managedIdsHelper(name: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(name)) {
    throw configError(`PermDock CLI: unsafe scope name '${name}'`);
  }
  return `managed_${name}_ids`;
}

/**
 * `managed_<root>_ids_for(p_user, p_grant)`: the `_for` form of
 * `managed_<root>_ids`.
 */
export function managedIdsForHelper(name: string): string {
  return `${managedIdsHelper(name)}_for`;
}

/**
 * `managed_<root>_rows(p_grant)`: fixed-column metadata read of the managed
 * root scope rows when `rls.manages.<scope>.columns` is configured.
 */
export function managedRowsHelper(name: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(name)) {
    throw configError(`PermDock CLI: unsafe scope name '${name}'`);
  }
  return `managed_${name}_rows`;
}

/**
 * `permitted_<scope>_ids_for(p_user, p_grant)`: the same ids for a user the
 * caller names.
 */
export function permittedForHelper(name: string): string {
  permittedIdsHelper(name);
  return scopeHelperName(SQL_HELPER_DEFS.permittedIdsFor, name);
}

/**
 * The helper returning the ids of scope `name` the subject holds any live
 * membership of.
 */
export function memberIdsHelper(name: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(name)) {
    throw configError(`PermDock CLI: unsafe scope name '${name}'`);
  }
  return scopeHelperName(SQL_HELPER_DEFS.memberIds, name);
}

/**
 * `member_<scope>_ids_for(p_user uuid)`: the same rows for a user the caller
 * names; the token hook's helper.
 */
export function memberForHelper(name: string): string {
  memberIdsHelper(name);
  return scopeHelperName(SQL_HELPER_DEFS.memberIdsFor, name);
}

/**
 * `member_<scope>_ids_of(p_user uuid)`: `member_<scope>_ids_for(p_user)` when
 * `p_user` is the caller and no rows otherwise, so `authenticated` may execute
 * it; better-supabase's `teamIdsOf` template calls it.
 */
export function memberOfHelper(name: string): string {
  memberIdsHelper(name);
  return scopeHelperName(SQL_HELPER_DEFS.memberIdsOf, name);
}

/** better-supabase's `bootstrapPermissions` reader. Part of the SQL contract. */
export const BOOTSTRAP_PERMISSIONS: string =
  SQL_HELPER_DEFS.bootstrapPermissions.name;

/** A scope better-supabase reads as its teams: `team` or `teams` (doctor BS417). */
export function isTeamScope(name: string): boolean {
  return /^teams?$/u.test(name);
}

/**
 * Whether `member_<scope>_ids_of` is generated: a team scope with
 * `member_<scope>_ids_for`.
 */
export function hasMemberOf(
  input: Parameters<typeof hasMemberFor>[0],
  name: string,
): boolean {
  return isTeamScope(name) && hasMemberFor(input, name);
}

/**
 * Whether scope `name` has a membership table or source on Supabase.
 * `member_<scope>_ids_for` is also written for a scope without one when another
 * scope has one, and then returns no rows.
 */
export function hasMemberFor(
  input: {
    readonly dialect: RlsDialect;
    readonly scopes: readonly Scope[];
    readonly memberships?: RlsMemberships;
    readonly memberSources?: readonly SqlMembershipSource[];
  },
  name: string,
): boolean {
  if (input.dialect !== "supabase") {
    return false;
  }
  return (
    memberForTable(input, name) !== undefined ||
    memberForSources(input, name).length > 0
  );
}

/**
 * Whether `permitted_<scope>_users` can list the members of one instance of
 * `name`: a mapped membership table, or sources that all read a table.
 */
export function hasPermittedUsers(
  input: {
    readonly scopes: readonly Scope[];
    readonly memberships?: RlsMemberships;
    readonly memberSources?: readonly SqlMembershipSource[];
  },
  name: string,
): boolean {
  if (memberForTable(input, name) !== undefined) {
    return true;
  }
  const sources = memberForSources(input, name);
  return (
    sources.length > 0 &&
    sources.every((source) => source.sql.holders !== undefined)
  );
}

/**
 * The table `member_<scope>_ids_for` reads for scope `name`, when `memberships`
 * maps one with its id column.
 */
export function memberForTable(
  input: {
    readonly scopes: readonly Scope[];
    readonly memberships?: RlsMemberships;
  },
  name: string,
): RlsMembershipTable | undefined {
  const table = scopeMembershipTable(input.memberships, input.scopes, name);
  return table !== undefined &&
    scopeColumn(table, input.scopes, name) !== undefined
    ? table
    : undefined;
}

/**
 * The sources `member_<scope>_ids_for` reads: none when a table is mapped, as
 * in `database` mode.
 */
export function memberForSources(
  input: {
    readonly scopes: readonly Scope[];
    readonly memberships?: RlsMemberships;
    readonly memberSources?: readonly SqlMembershipSource[];
  },
  name: string,
): readonly SqlMembershipSource[] {
  if (memberForTable(input, name) !== undefined) {
    return [];
  }
  return (input.memberSources ?? []).filter(
    (source) => source.sql.scope === undefined || source.sql.scope === name,
  );
}

/**
 * The membership sources that can hold scope `name` when `memberships` maps no
 * table for it: every `tableMembershipSource` source and the
 * `junctionMembershipSource` sources of that scope. Empty outside `database`
 * mode.
 */
export function scopeSources(
  ctx: RlsSqlContext,
  name: string,
): readonly SqlMembershipSource[] {
  if (ctx.authorize !== "database" || scopeTable(ctx, name) !== undefined) {
    return [];
  }
  return (ctx.sources ?? []).filter(
    (source) => source.sql.scope === undefined || source.sql.scope === name,
  );
}

/**
 * The membership table mapped for scope `name`, with the column of its id and
 * of the first scope's id.
 */
export function scopeTable(
  ctx: RlsSqlContext,
  name: string,
):
  | {
      readonly table: RlsMembershipTable;
      readonly column: string;
      readonly tenantColumn?: string;
    }
  | undefined {
  const table = scopeMembershipTable(ctx.memberships, ctx.scopes, name);
  if (table === undefined) {
    return undefined;
  }
  const column = scopeColumn(table, ctx.scopes, name);
  if (column === undefined) {
    return undefined;
  }
  const root = rootScope(ctx.scopes);
  const tenantColumn =
    root !== undefined && scopeChain(ctx.scopes, name).includes(root)
      ? scopeColumn(table, ctx.scopes, root)
      : undefined;
  return tenantColumn === undefined
    ? { table, column }
    : { table, column, tenantColumn };
}
