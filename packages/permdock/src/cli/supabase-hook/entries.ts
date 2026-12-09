import type { RlsActiveRow } from "../types.ts";
import type { Parts } from "./parts.ts";

import { qualifySqlTable } from "../../core/sql.ts";
import { activeRowSql } from "../sql/active.ts";
import {
  quoteIdent,
  quoteLiteral,
  quoteQualified,
  quoteTable,
} from "../sql/quote.ts";
import { entriesSql, typedSourceUsers } from "./memberships.ts";

export const MEMBERSHIPS_FOR = "memberships_for";
export const SUSPENDED_IN_FOR = "suspended_in_for";
export const DISABLED_IN_FOR = "disabled_in_for";
/** The `suspended_in` claim holds at most this many tenant ids. */
const SUSPENDED_IN_LIMIT = 16;
const GLOBAL_ROLES_FOR = "global_roles_for";

function qualified(parts: Parts, name: string): string {
  return `${quoteIdent(parts.schema)}.${name}`;
}

/**
 * `memberships_for(p_user uuid) returns table(ord int, entry jsonb)`: every
 * membership entry the hook and `subject_for` read, one row per entry in the
 * shape of a token's `memberships` claim. Both callers order and budget the
 * rows themselves; the function never truncates. A suspended user has no
 * entries, and an entry in a suspended tenant (`rls.suspension.scopes.<root>`)
 * is dropped unless it carries the keys the tenant keeps, whatever the source
 * filters itself. `security definer`, and it never compares `p_user` with
 * `auth.uid()`. Execute belongs to `supabase_auth_admin` only.
 */
export function membershipEntriesSql(parts: Parts): string {
  const suspended =
    parts.tenants === undefined
      ? ""
      : `\n\n${suspendedInSql(parts, parts.tenants)}`;
  const disabled = parts.disabledIn ? `\n\n${disabledInSql(parts)}` : "";
  return `${entriesFunction(parts, false)}\n\n${entriesFunction(parts, true)}${suspended}${disabled}`;
}

/**
 * `suspended_in_for(p_user uuid) returns jsonb`: the ids of the tenants where
 * `p_user` holds a membership entry while the tenant is suspended
 * (`rls.suspension.scopes.<root>`) and the entry keeps nothing, as a sorted
 * array of at most 16 ids; `[]` for none. It reads the entries that
 * `memberships_for` drops: each source's rows without its own tenant suspension
 * filter, so a source that declares the suspension itself still reports it. A
 * disabled membership row is no tenant suspension (`disabled_in_for` reports
 * it). A suspended user answers `[]`. `security definer`; execute belongs to
 * `supabase_auth_admin` only.
 */
function suspendedInSql(
  parts: Parts,
  tenants: NonNullable<Parts["tenants"]>,
): string {
  const fn = qualified(parts, SUSPENDED_IN_FOR);
  const suspended =
    parts.users === undefined
      ? ""
      : `
  if not ${activeRowSql(parts.users, "p_user")} then
    return '[]'::jsonb;
  end if;`;
  return `-- the tenants p_user is a member of while the tenant is suspended, so a reader tells a suspension from a missing membership; no client role may execute it
create or replace function ${fn}(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare${typedSourceUsers(parts)}
  ids jsonb;
begin${suspended}
  select coalesce(jsonb_agg(t.tenant order by t.tenant), '[]'::jsonb) into ids
  from (
    select distinct x.tenant
    from (
${entriesSql(parts, true).replaceAll(/^/gmu, "      ")}
    ) x
    where x.tenant is not null${parts.disabledIn ? "\n      and not x.disabled" : ""}
      and not (x.entry ? 'keep')
      and not ${activeTenantSql(tenants, "x.tenant")}
    order by x.tenant
    limit ${String(SUSPENDED_IN_LIMIT)}
  ) t;
  return ids;
end;
$$;
revoke execute on function ${fn}(uuid) from public, anon, authenticated;`;
}

/**
 * `disabled_in_for(p_user uuid) returns jsonb`: the ids of the tenants where
 * `p_user` holds a disabled membership row and no membership entry, as a sorted
 * array of at most 16 ids; `[]` for none. A tenant that is itself suspended is
 * left to `suspended_in_for`. A suspended user answers `[]`. `security
 * definer`; execute belongs to `supabase_auth_admin` only.
 */
function disabledInSql(parts: Parts): string {
  const fn = qualified(parts, DISABLED_IN_FOR);
  const suspended =
    parts.users === undefined
      ? ""
      : `
  if not ${activeRowSql(parts.users, "p_user")} then
    return '[]'::jsonb;
  end if;`;
  const tenantActive =
    parts.tenants === undefined
      ? ""
      : `\n      and ${activeTenantSql(parts.tenants, "x.tenant")}`;
  return `-- the tenants where p_user holds only disabled membership rows, so a reader tells a disabled membership from a missing one; no client role may execute it
create or replace function ${fn}(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare${typedSourceUsers(parts)}
  ids jsonb;
begin${suspended}
  select coalesce(jsonb_agg(t.tenant order by t.tenant), '[]'::jsonb) into ids
  from (
    select distinct x.tenant
    from (
${entriesSql(parts, true).replaceAll(/^/gmu, "      ")}
    ) x
    where x.tenant is not null
      and x.disabled${tenantActive}
      and not exists (
        select 1 from ${qualified(parts, MEMBERSHIPS_FOR)}(p_user, x.tenant) e
      )
    order by x.tenant
    limit ${String(SUSPENDED_IN_LIMIT)}
  ) t;
  return ids;
end;
$$;
revoke execute on function ${fn}(uuid) from public, anon, authenticated;`;
}

/**
 * `memberships_for(p_user uuid, p_tenant text)`: the entries of `p_tenant`
 * alone, filtered inside each source's read so a user in many tenants costs one
 * tenant's rows. A null or unknown tenant answers no rows. `p_tenant` is text
 * because an entry's tenant is the text of its id; `subject_for(p_user,
 * p_tenant)` passes its tenant cast to text. Execute belongs to no client
 * role.
 */
function entriesFunction(parts: Parts, tenant: boolean): string {
  const fn = qualified(parts, MEMBERSHIPS_FOR);
  const params = tenant ? "p_user uuid, p_tenant text" : "p_user uuid";
  const types = tenant ? "uuid, text" : "uuid";
  const suspended =
    parts.users === undefined
      ? ""
      : `
  if not ${activeRowSql(parts.users, "p_user")} then
    return;
  end if;`;
  const filters = [
    ...(tenant ? ["x.tenant = p_tenant"] : []),
    ...(parts.tenants === undefined
      ? []
      : [
          `(x.tenant is null or x.entry ? 'keep' or ${activeTenantSql(parts.tenants, "x.tenant")})`,
        ]),
  ];
  return `-- the membership entries ${tenant ? "of one tenant that subject_for(p_user, p_tenant) reads" : "the hook and subject_for read for p_user"}; no client role may execute it
create or replace function ${fn}(${params})
returns table (ord integer, entry jsonb)
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare${typedSourceUsers(parts)}
begin${suspended}
  return query
  select x.ord, x.entry${plansEntrySql(parts, "x.entry")}
  from (
${entriesSql(parts).replaceAll(/^/gmu, "    ")}
  ) x${filters.length === 0 ? "" : `\n  where ${filters.join("\n    and ")}`};
end;
$$;
revoke execute on function ${fn}(${types}) from public, anon, authenticated;`;
}

/**
 * Whether the tenant whose id is the text `id` has an active row. Compared as
 * text, like the per-source filters: the tenants table's id column need not
 * have the root scope's type, and a failed cast would fail the token hook.
 */
function activeTenantSql(row: RlsActiveRow, id: string): string {
  const where = [`s.${quoteIdent(row.id)}::text = ${id}`];
  if (row.disabledAt !== undefined) {
    where.push(`s.${quoteIdent(row.disabledAt)} is null`);
  }
  if (row.status !== undefined) {
    const values = (row.active ?? []).map(quoteLiteral).join(", ");
    where.push(
      `s.${quoteIdent(row.status)}::text = any(array[${values}]::text[])`,
    );
  }
  return `exists (select 1 from ${quoteTable(qualifySqlTable(row.table))} s where ${where.join(" and ")})`;
}

/**
 * `global_roles_for(p_user uuid) returns jsonb`: the sorted, distinct global
 * roles of `p_user` as a json array, for the hook's `roles` and `user_role`
 * claims and for `subject_for`. Empty without a roles source. `security
 * definer`, like `memberships_for`, so the hook needs no grant on the roles
 * tables.
 */
export function globalRolesSql(parts: Parts): string {
  const rows = parts.roles;
  if (rows === undefined) {
    return "";
  }
  const fn = qualified(parts, GLOBAL_ROLES_FOR);
  return `-- the global roles of p_user as a json array; no client role may execute it
create or replace function ${fn}(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_roles_user ${quoteQualified(rows.table)}.${quoteIdent(rows.user)}%type := p_user;
  held jsonb;
begin
  select coalesce(jsonb_agg(distinct ${rows.roleSql} order by ${rows.roleSql}) filter (where ${rows.roleSql} is not null), '[]'::jsonb)
    into held
    from ${rows.from}
    where ${rows.userSql} = v_roles_user;
  return held;
end;
$$;
revoke execute on function ${fn}(uuid) from public, anon, authenticated;`;
}

/**
 * Execute on both readers for the invoker hook, which runs as
 * `supabase_auth_admin`.
 */
export function entriesGrantsSql(parts: Parts): string {
  const names = [
    MEMBERSHIPS_FOR,
    ...(parts.roles === undefined ? [] : [GLOBAL_ROLES_FOR]),
    ...(parts.tenants === undefined ? [] : [SUSPENDED_IN_FOR]),
    ...(parts.disabledIn ? [DISABLED_IN_FOR] : []),
  ];
  return names
    .map(
      (name) =>
        `\ngrant execute on function ${qualified(parts, name)}(uuid) to supabase_auth_admin;`,
    )
    .join("");
}

/** The `held` assignment, from `global_roles_for` or an empty array. */
export function heldSql(parts: Parts, user: string): string {
  return parts.roles === undefined
    ? `  held := '[]'::jsonb;`
    : `  held := ${qualified(parts, GLOBAL_ROLES_FOR)}(${user});`;
}

/**
 * ` || {"plans": [...]}` for a root-scope entry whose tenant holds plans
 * (`rls.plans`, `jwt` mode): the active, unexpired plan names. Such an entry is
 * not a plain one, so the compact claim writes it in the object form and the
 * budget counts its bytes. Empty without `rls.plans`.
 */
function plansEntrySql(parts: Parts, entry: string): string {
  const plans = parts.plans;
  if (plans === undefined) {
    return "";
  }
  const plan = quoteIdent(plans.plan);
  const expiry =
    plans.expiresAt === undefined
      ? ""
      : `
        and (p.${quoteIdent(plans.expiresAt)} is null or p.${quoteIdent(plans.expiresAt)} > now())`;
  return ` || coalesce((
      select jsonb_build_object('plans', jsonb_agg(p.${plan}::text order by p.${plan}::text))
      from ${quoteQualified(plans.table)} p
      where ${entry} ->> 'scope' = ${quoteLiteral(parts.root)}
        and p.${quoteIdent(plans.tenant)}::text = ${entry} ->> 'id'
        and p.${plan} is not null${expiry}
      having count(*) > 0
    ), '{}'::jsonb)`;
}

/** The tenant id of an entry, as the hook orders by it. */
export function entryTenantSql(parts: Parts, alias: string): string {
  const root = quoteLiteral(parts.root);
  return `case when ${alias}.entry ->> 'scope' = ${root} then ${alias}.entry ->> 'id' else ${alias}.entry -> 'within' ->> ${root} end`;
}
