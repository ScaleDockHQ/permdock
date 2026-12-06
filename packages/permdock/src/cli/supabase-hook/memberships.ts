import type { Scope } from "../../core/scopes.ts";
import type {
  SupabaseManifestActiveFrom,
  SupabaseManifestMembership,
} from "../../supabase/manifest.ts";
import type { RoleSource } from "../../supabase/roles.ts";
import type { SqlMembershipSource } from "../../supabase/sources.ts";
import type { RoleMap, RoleThrough } from "../../supabase/types.ts";
import type {
  RlsMembershipTable,
  RlsMemberships,
  RlsSuspension,
  SupabaseHookConfig,
} from "../types.ts";
import type { Parts } from "./parts.ts";

import { scopeColumn } from "../../conditions/compile.ts";
import { resolveScope, scopeChain } from "../../core/scopes.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { roleManifest } from "../../supabase/roles.ts";
import { junctionMembershipSource } from "../../supabase/sources.ts";
import { configError } from "../core/errors.ts";
import {
  hasMemberFor,
  hasPermittedUsers,
  memberForSources,
  memberForTable,
  memberRoleOf,
} from "../sql/names.ts";
import { quoteIdent, quoteLiteral, quoteQualified } from "../sql/quote.ts";

type MemberForInput = {
  readonly scopes: readonly Scope[];
  readonly memberships?: RlsMemberships;
  readonly memberSources: readonly SqlMembershipSource[];
};

export function memberForPlan(input: MemberForInput): {
  readonly memberFor: readonly string[];
  readonly holders: readonly string[];
  readonly memberships: readonly SupabaseManifestMembership[];
} {
  const memberFor = input.scopes
    .map((scope) => scope.name)
    .filter((name) => hasMemberFor({ dialect: "supabase", ...input }, name));
  const holders = memberFor.filter((name) => hasPermittedUsers(input, name));
  const entries = new Map<string, SupabaseManifestMembership>();
  for (const name of memberFor) {
    const mapped = memberForTable(input, name);
    const found =
      mapped === undefined
        ? memberForSources(input, name).map((source) => source.sql.manifest)
        : [mappedMembership(mapped, input.scopes, name)];
    for (const entry of found) {
      entries.set(JSON.stringify(entry), entry);
    }
  }
  return { memberFor, holders, memberships: [...entries.values()] };
}

/**
 * An `rls.memberships` table in the manifest's `tableMembershipSource` /
 * `junctionMembershipSource` shape, for scope `name`.
 */
function mappedMembership(
  mapped: RlsMembershipTable,
  scopes: readonly Scope[],
  name: string,
): SupabaseManifestMembership {
  const id = scopeColumn(mapped, scopes, name) ?? "";
  const within: Record<string, string> = {};
  for (const ancestor of scopeChain(scopes, name).slice(1)) {
    const column = scopeColumn(mapped, scopes, ancestor);
    if (column !== undefined) {
      within[ancestor] = column;
    }
  }
  const role = memberRoleOf(mapped);
  const columns = [
    mapped.user,
    id,
    ...role.columns,
    ...Object.values(within),
    ...(typeof mapped.via === "string" ? [mapped.via] : []),
    ...(mapped.expiresAt === undefined ? [] : [mapped.expiresAt]),
    ...(mapped.disabledAt === undefined ? [] : [mapped.disabledAt]),
  ];
  return {
    table: qualifySqlTable(mapped.table),
    user: { column: mapped.user },
    scope: { value: name },
    id: { column: id },
    role: roleManifest(role),
    ...(Object.keys(within).length === 0
      ? {}
      : { within: { columns: within } }),
    ...(mapped.via === undefined
      ? {}
      : {
          via:
            typeof mapped.via === "string"
              ? { column: mapped.via }
              : { value: mapped.via.value },
        }),
    ...(mapped.expiresAt === undefined
      ? {}
      : { expiresAt: { column: mapped.expiresAt } }),
    ...(mapped.disabledAt === undefined
      ? {}
      : { disabledAt: { column: mapped.disabledAt } }),
    columns: [...new Set(columns)],
  };
}

export function positiveInteger(value: unknown, label: string): number {
  const number = typeof value === "string" ? Number(value) : value;
  if (typeof number !== "number" || !Number.isInteger(number) || number <= 0) {
    throw configError(`PermDock CLI: ${label} must be a positive integer`);
  }
  return number;
}

/**
 * Where the hook reads the active first-scope id: `supabase.hook.activeFrom`,
 * or `app_metadata.active_<root>` by default.
 */
export function activeSource(
  input: SupabaseHookConfig["activeFrom"],
  root: string,
): SupabaseManifestActiveFrom {
  const spec = input ?? `app_metadata.active_${root}`;
  if (typeof spec === "string" && spec.startsWith("app_metadata.")) {
    const key = spec.slice("app_metadata.".length);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/u.test(key)) {
      throw configError(`PermDock CLI: unsafe app_metadata key '${key}'`);
    }
    return { appMetadata: key };
  }
  if (typeof spec !== "string") {
    return { table: spec.table, column: spec.column, id: spec.id ?? "id" };
  }
  const dot = spec.lastIndexOf(".");
  if (dot <= 0) {
    throw configError(
      `PermDock CLI: --active-from must be app_metadata.<key> or <table>.<column>, got '${spec}'`,
    );
  }
  return { table: spec.slice(0, dot), column: spec.slice(dot + 1), id: "id" };
}

/**
 * SQL for the active first-scope id, as text, for user `uid`; a table source
 * compares its id column with `v_active_user`, declared as `userType`.
 */
export function activeFromSql(
  input: SupabaseHookConfig["activeFrom"],
  root: string,
): { readonly sql: string; readonly userType?: string } {
  const from = activeSource(input, root);
  if ("appMetadata" in from) {
    return {
      sql: `claims -> 'app_metadata' ->> ${quoteLiteral(from.appMetadata)}`,
    };
  }
  return {
    sql: `(select a.${quoteIdent(from.column)}::text from ${quoteQualified(from.table)} a where a.${quoteIdent(from.id)} = v_active_user)`,
    userType: `${quoteQualified(from.table)}.${quoteIdent(from.id)}%type`,
  };
}

/**
 * One variable per user-keyed table `memberships_for` reads, holding the user
 * (a uuid, as Supabase Auth issues) as that column's type, so each lookup
 * compares the column uncast and its index applies.
 */
export function typedSourceUsers(parts: Parts): string {
  return parts.sources
    .map(
      (source, index) =>
        `\n  v_user_${String(index)} ${source.sql.userType} := p_user;`,
    )
    .join("");
}

/**
 * The remaining user-keyed variables of the hook: the attribute row and the
 * active-tenant row, each as its column's type.
 */
export function typedUsers(parts: Parts): string {
  const vars = [
    ...(parts.attrs?.table === undefined || parts.attrs.columns.length === 0
      ? []
      : [
          `v_attrs_user ${quoteQualified(parts.attrs.table)}.${quoteIdent(parts.attrs.id)}%type := uid;`,
        ]),
    ...(parts.active.userType === undefined
      ? []
      : [`v_active_user ${parts.active.userType} := uid;`]),
  ];
  return vars.map((line) => `\n  ${line}`).join("");
}

function isRoleList(
  role: RlsMembershipTable["role"],
): role is readonly RoleSource[] {
  return Array.isArray(role);
}

function junctionRoles(
  role: RlsMembershipTable["role"],
):
  | string
  | RoleMap
  | RoleThrough
  | { readonly sources: readonly RoleSource[] } {
  if (isRoleList(role)) {
    return { sources: role };
  }
  return role;
}

/**
 * `supabase.hook.memberships`, or one junction source per `rls.memberships`
 * scope table when the hook leaves memberships unset. The junction sources read
 * `suspension`, so a suspended instance's rows carry the keys it keeps.
 */
export function hookMemberships(
  memberships: readonly SqlMembershipSource[] | undefined,
  tables: RlsMemberships | undefined,
  scopes: readonly Scope[],
  suspension?: RlsSuspension,
): readonly SqlMembershipSource[] {
  if (memberships !== undefined) {
    return memberships;
  }
  return Object.entries(tables?.scopes ?? {}).map(([key, table]) => {
    const scope = resolveScope(scopes, key) ?? key;
    const id = scopeColumn(table, scopes, scope) ?? table.id;
    const within: Record<string, string> = {};
    for (const ancestor of scopeChain(scopes, scope).slice(1)) {
      const column = scopeColumn(table, scopes, ancestor);
      if (column !== undefined) {
        within[ancestor] = column;
      }
    }
    return junctionMembershipSource({
      table: table.table,
      scope,
      ...(id === undefined ? {} : { id }),
      user: table.user,
      roles: junctionRoles(table.role),
      ...(Object.keys(within).length === 0 ? {} : { within }),
      ...(table.expiresAt === undefined ? {} : { expiresAt: table.expiresAt }),
      ...(table.disabledAt === undefined
        ? {}
        : { disabledAt: table.disabledAt }),
      ...(typeof table.via === "object" ? { via: table.via.value } : {}),
      ...(suspension === undefined ? {} : { suspension }),
    });
  });
}

export function checkSources(parts: {
  readonly sources: readonly SqlMembershipSource[];
  readonly scopes: readonly Scope[];
}): void {
  if (parts.sources.length === 0) {
    throw configError(
      "PermDock CLI: supabase.hook.memberships needs at least one tableMembershipSource, junctionMembershipSource or blockMembershipSource source, or rls.memberships",
    );
  }
  for (const source of parts.sources) {
    if (source.sql === undefined || typeof source.sql.select !== "function") {
      throw configError(
        "PermDock CLI: supabase.hook.memberships takes tableMembershipSource, junctionMembershipSource or blockMembershipSource sources from permdock/supabase",
      );
    }
    const scope = source.sql.scope;
    if (scope === undefined) {
      continue;
    }
    const name = resolveScope(parts.scopes, scope);
    if (name !== scope) {
      throw configError(
        `PermDock CLI: the ${source.sql.table} source names scope '${scope}', which the policy does not declare by that name`,
      );
    }
    const chain = scopeChain(parts.scopes, scope);
    const holds = new Set(source.sql.holds ?? [scope]);
    const missing = chain.filter((ancestor) => !holds.has(ancestor));
    if (missing.length > 0) {
      throw configError(
        `PermDock CLI: the ${source.sql.table} source needs within columns for ${missing.join(", ")}: a ${scope} membership without every ancestor grants nothing`,
      );
    }
  }
}

/**
 * The entries of every source, one `select` per source joined by `union all`.
 * `suspended` reads each source's `selectSuspended` instead, adding the
 * `disabled` column: the rows a suspended tenant or a disabled membership row
 * voids stay, for `suspended_in_for` and `disabled_in_for`.
 */
export function entriesSql(parts: Parts, suspended = false): string {
  const tenant = `case when s.scope = ${quoteLiteral(parts.root)} then s.id else s.within ->> ${quoteLiteral(parts.root)} end`;
  const read = (source: SqlMembershipSource, user: string): string => {
    const open = suspended ? source.sql.selectSuspended : undefined;
    return open === undefined ? source.sql.select(user) : open(user);
  };
  const disabled = (source: SqlMembershipSource): string =>
    suspended
      ? `,\n  ${source.sql.selectSuspended === undefined ? "false" : "s.disabled"} as disabled`
      : "";
  const selects = parts.sources.map(
    (source, index) => `select ${String(index)} as ord,
  (${tenant}) as tenant${disabled(source)},
  jsonb_strip_nulls(jsonb_build_object(
    'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
    'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
    'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
    'managed_by', s.managed_by, 'entitlements', s.seats${source.sql.keeps ? ", 'keep', s.keep" : ""}
  )) as entry
from (
${read(source, `v_user_${String(index)}`).replaceAll(/^/gmu, "  ")}
) s`,
  );
  return selects.join("\nunion all\n");
}
