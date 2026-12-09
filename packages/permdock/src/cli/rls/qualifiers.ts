import type { RlsQualifierPlan, RlsSqlContext } from "../sql/context.ts";

import { QUALIFIER_VALUE } from "../../core/qualifiers.ts";
import { sqlTextArray } from "../../core/sql.ts";
import { graphSqlName } from "../sql/names.ts";
import { qualified, quoteIdent, quoteLiteral } from "../sql/quote.ts";
import { CUSTOM_ROLES } from "../sql/shared.ts";

/** The SQL form of `QUALIFIER_VALUE`, which the stored column checks. */
export const QUALIFIER_PATTERN: string = QUALIFIER_VALUE.source;

/**
 * `permitted_<snake_case resource>_qualifiers(p_grant)`: the `(tenant_id,
 * qualifier)` pairs at which the caller holds `p_grant`, read from the `<grant
 * key>@<qualifier>` keys their custom roles compile to, and only while the
 * value is in `rls.qualifiers.<resource>`. Part of the SQL contract.
 */
export function qualifiersHelper(resource: string): string {
  const name = graphSqlName(resource);
  if (name === undefined) {
    throw new TypeError(
      `PermDock CLI: resource '${resource}' is not a SQL name, so the RLS generator cannot name its qualifier helper`,
    );
  }
  return `permitted_${name}_qualifiers`;
}

/** The plan of `resource`, when custom roles compile qualifiers for it. */
export function qualifierPlanOf(
  ctx: RlsSqlContext,
  resource: string,
): RlsQualifierPlan | undefined {
  return ctx.customRoles?.qualifiers?.find(
    (plan) => plan.resource === resource,
  );
}

/** Every instance permission key of a qualified resource, sorted. */
export function qualifiedKeys(ctx: RlsSqlContext): readonly string[] {
  return (ctx.customRoles?.qualifiers ?? [])
    .flatMap((plan) => plan.permissions)
    .toSorted();
}

/**
 * The policy-side test for a qualified grant key: the row's tenant and
 * qualifier field are a pair the caller holds. Each `(select …)` runs once per
 * statement as an InitPlan; the two `= any(array(…))` lead so an index on
 * `(<tenant>, <field>)` serves them, and the row-pair `in` keeps a value held
 * in one tenant from reaching another.
 */
export function qualifiedAccessSql(
  ctx: RlsSqlContext,
  plan: RlsQualifierPlan,
  grantKey: string,
  tenantColumn: string,
  fieldType: string | undefined,
): string {
  const fn = `${qualified(ctx, qualifiersHelper(plan.resource))}(${quoteLiteral(grantKey)})`;
  const field = quoteIdent(plan.field);
  const tenant = quoteIdent(tenantColumn);
  const value =
    fieldType === undefined || fieldType === "text"
      ? "q.qualifier"
      : `q.qualifier::${fieldType}`;
  return `(${tenant} = any(array(select q.tenant_id from ${fn} q)) and ${field} = any(array(select ${value} from ${fn} q)) and (${tenant}, ${field}) in (select q.tenant_id, ${value} from ${fn} q))`;
}

/**
 * `p_allow` without the qualified entries (`<qualified key>@<value>`), which
 * the qualified arm of `permdock_custom_keys` resolves instead.
 */
export function unqualifiedAllowSql(
  ctx: RlsSqlContext,
  current: (expr: string) => string,
): string {
  const keys = qualifiedKeys(ctx);
  return `array(select pdk_a.e from unnest(coalesce(p_allow, '{}'::text[])) pdk_a(e) where not (strpos(pdk_a.e, '@') > 0 and ${current("split_part(pdk_a.e, '@', 1)")} = any(${sqlTextArray(keys)})))`;
}

/**
 * The qualified arm of `permdock_custom_keys`: an allow `<key>@<value>` of a
 * qualified permission reaches each ceiling allow of the permission as `<grant
 * key>@<value>`, and its ceiling denies as they are, unless an own deny removes
 * the permission or an include already grants it, as `resolveCustomRole` does.
 */
export function qualifiedKeysArmSql(
  ctx: RlsSqlContext,
  current: (expr: string) => string,
): string {
  const keys = qualifiedKeys(ctx);
  const ceiling = qualified(ctx, CUSTOM_ROLES.ceiling);
  const rp = qualified(ctx, "role_permissions");
  return `  union
  select pdk_c.grant_key || case when pdk_c.effect = 'allow' then '@' || pdk_q.qualifier else '' end
  from (
    select ${current("split_part(pdk_a.e, '@', 1)")} as permission, split_part(pdk_a.e, '@', 2) as qualifier
    from unnest(coalesce(p_allow, '{}'::text[])) pdk_a(e)
    where strpos(pdk_a.e, '@') > 0
      and ${current("split_part(pdk_a.e, '@', 1)")} = any(${sqlTextArray(keys)})
  ) pdk_q
  join ${ceiling} pdk_c on pdk_c.permission = pdk_q.permission and pdk_c.scope = p_scope
  where pdk_q.qualifier ~ ${quoteLiteral(QUALIFIER_PATTERN)}
    and pdk_q.permission not in (select ${current("pdk_d.d")} from unnest(coalesce(p_deny, '{}'::text[])) pdk_d(d))
    and not exists (
      select 1 from ${rp} pdk_r
      where pdk_r.role = any(coalesce(p_include, '{}'::text[]))
        and pdk_r.effect = 'allow'
        and ${current("pdk_r.permission")} = pdk_q.permission
    )`;
}

/**
 * `permdock_custom_keys` with qualified entries: they leave `p_allow` for the
 * body's own arms and reach their `<grant key>@<value>` keys through one more
 * arm. Unchanged when no resource is qualified.
 */
export function withQualifiedKeys(
  ctx: RlsSqlContext,
  sql: string,
  current: (expr: string) => string,
): string {
  if (qualifiedKeys(ctx).length === 0) {
    return sql;
  }
  const start = sql.indexOf("as $$\n");
  const end = sql.indexOf("\n$$;", start);
  if (start === -1 || end === -1) {
    return sql;
  }
  const head = sql.slice(0, start + "as $$\n".length);
  const body = sql
    .slice(head.length, end)
    .replaceAll("p_allow", unqualifiedAllowSql(ctx, current));
  return `${head}${body}\n${qualifiedKeysArmSql(ctx, current)}${sql.slice(end)}`;
}
