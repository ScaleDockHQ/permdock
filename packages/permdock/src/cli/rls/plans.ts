import type { PlanGrantee } from "../../core/grantee.ts";
import type { Policy } from "../../index.ts";
import type { ResolvedRlsPlans, RlsSqlContext } from "../sql/context.ts";
import type { RlsPlans } from "../types.ts";
import type { Body } from "./helper-bodies.ts";

import { scopeField } from "../../core/tenancy.ts";
import { listPlans } from "../../core/vocabulary.ts";
import { configError } from "../core/errors.ts";
import { scopeTypeOf } from "../sql/columns.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { PLANS, rootName } from "../sql/shared.ts";
import { subjectIdSql } from "../sql/subject.ts";
import { functionBody, memoizes } from "./helper-bodies.ts";
import { memberBodyFor } from "./helper-members.ts";
import { activeTenant, narrowsTo } from "./helper-rows.ts";
import { memoUserSql } from "./interactive-only.ts";

/**
 * Validates `rls.plans` and pairs it with the plan names the policy declares
 * with `definePlans`: a name outside that set holds nothing.
 */
export function resolvePlans(
  plans: RlsPlans | undefined,
  policy: Policy,
): ResolvedRlsPlans | undefined {
  if (plans === undefined) {
    return undefined;
  }
  const row: Record<string, unknown> = { ...plans };
  for (const key of ["table", "tenant", "plan"]) {
    if (typeof row[key] !== "string" || row[key] === "") {
      throw configError(
        `PermDock CLI: rls.plans.${key} must name a ${key === "table" ? "table" : "column"}`,
      );
    }
  }
  if (
    plans.expiresAt !== undefined &&
    (typeof plans.expiresAt !== "string" || plans.expiresAt === "")
  ) {
    throw configError("PermDock CLI: rls.plans.expiresAt must name a column");
  }
  const declaredPlans = listPlans(policy.vocabulary.plans);
  const declared = declaredPlans.map((plan) => plan.key).toSorted();
  if (declared.length === 0) {
    throw configError(
      "PermDock CLI: rls.plans needs a policy that declares its plans with definePlans; a plan name the policy does not declare holds nothing",
    );
  }
  const defaults = declaredPlans
    .filter((plan) => plan.default === true)
    .map((plan) => ({
      key: plan.key,
      excludedBy: [...(plan.excludedBy ?? [])].toSorted(),
    }))
    .toSorted((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return {
    table: quoteQualified(plans.table),
    tenant: quoteIdent(plans.tenant),
    plan: quoteIdent(plans.plan),
    ...(plans.expiresAt === undefined
      ? {}
      : { expiresAt: quoteIdent(plans.expiresAt) }),
    declared,
    ...(defaults.length === 0 ? {} : { defaults }),
  };
}

/**
 * A `plan()` grantee as a check that the row's tenant holds the plan: `<tenant
 * column> = any(array(select tenants_with_plan('<name>')))`, one uncorrelated
 * call per statement like `permitted_<scope>_ids`.
 */
export function planGranteeSql(
  ctx: RlsSqlContext,
  policy: Policy,
  grantee: PlanGrantee,
  grant: {
    readonly permission: { readonly key: string; readonly resource: string };
  },
): string {
  const root = rootName(ctx);
  const column = scopeField(
    policy.resources.get(grant.permission.resource),
    root,
    ctx.scopes,
  );
  if (column === undefined) {
    throw configError(
      `PermDock CLI: grant ${grant.permission.key} is limited to plan ${grantee.plan}, which RLS checks on the ${root} column of ${grant.permission.resource}; declare a memberOf relation to ${root} on it`,
    );
  }
  return `${quoteIdent(column)} = any(array(select ${qualified(ctx, PLANS.tenantsWithPlan)}(${quoteLiteral(grantee.plan)})))`;
}

/**
 * The tenants (instances of the first scope) the caller is a live member of
 * where the tenant holds `p_plan`. A name the policy does not declare returns
 * nothing. `database` mode reads `rls.plans` with owner rights, so a client
 * needs no grant on it; `jwt` mode reads the `plans` entry of the root-scope
 * membership the hook wrote, so a change is live at the next token.
 */
export function tenantsWithPlanBody(
  ctx: RlsSqlContext,
  plans: ResolvedRlsPlans,
): Body {
  const root = rootName(ctx);
  const type = scopeTypeOf(ctx, root);
  const declared = `p_plan = any(array[${plans.declared.map((name) => quoteLiteral(name)).join(", ")}]::text[])`;
  const active = activeTenant(ctx);
  const defaults = plans.defaults ?? [];
  if (ctx.authorize !== "database") {
    if (defaults.length === 0) {
      const members = memberBodyFor(ctx, root, type, { plan: "p_plan" });
      return {
        ...members,
        sql: `${members.sql}
    and ${declared}${narrowsTo(ctx, root) ? `\n    and (${active} is null or m ->> 'id' = ${active})` : ""}`,
      };
    }
    const members = memberBodyFor(ctx, root, type, {});
    const defaultArms = defaults.map((entry) => {
      if (entry.excludedBy.length === 0) {
        return `(p_plan = ${quoteLiteral(entry.key)})`;
      }
      const blockers = entry.excludedBy.map(quoteLiteral).join(", ");
      return `(p_plan = ${quoteLiteral(entry.key)} and not (coalesce(m -> 'plans', '[]'::jsonb) ?| array[${blockers}]::text[]))`;
    });
    return {
      ...members,
      sql: `${members.sql}
    and ${declared}${narrowsTo(ctx, root) ? `\n    and (${active} is null or m ->> 'id' = ${active})` : ""}
    and ((coalesce(m -> 'plans', '[]'::jsonb) ? p_plan) or ${defaultArms.join(" or ")})`,
    };
  }
  const members = memberBodyFor(ctx, root, type, {});
  const expiry =
    plans.expiresAt === undefined
      ? ""
      : `\n      and (p.${plans.expiresAt} is null or p.${plans.expiresAt} > now())`;
  const explicit = `exists (
      select 1 from ${plans.table} p
      where p.${plans.tenant} = t.id
      and p.${plans.plan} = p_plan${expiry}
    )`;
  const defaultArms = defaults.map((entry) => {
    if (entry.excludedBy.length === 0) {
      return `(p_plan = ${quoteLiteral(entry.key)})`;
    }
    const blockers = entry.excludedBy.map(quoteLiteral).join(", ");
    return `(p_plan = ${quoteLiteral(entry.key)} and not exists (
      select 1 from ${plans.table} p
      where p.${plans.tenant} = t.id
      and p.${plans.plan} = any(array[${blockers}]::text[])${expiry}
    ))`;
  });
  const check =
    defaultArms.length === 0
      ? explicit
      : `(${explicit} or ${defaultArms.join(" or ")})`;
  const base: Body = {
    ...members,
    sql: `  select t.id
  from (
${members.sql}
  ) t(id)
  where ${declared}${narrowsTo(ctx, root) ? `\n    and (${active} is null or t.id::text = ${active})` : ""}
    and ${check}`,
  };
  if (!memoizes(ctx)) {
    return base;
  }
  return {
    ...base,
    memo: {
      type,
      scope: `plan_${root}`,
      user: memoUserSql(ctx, subjectIdSql(ctx)),
      key: "coalesce(p_plan, '')",
      ...(ctx.memo === undefined ? {} : { api: ctx.memo }),
      ...(ctx.memoSpan === undefined ? {} : { span: ctx.memoSpan }),
    },
  };
}

/**
 * `tenants_with_plan(p_plan text)`: the caller's tenants that hold a plan. An
 * empty list for an anonymous caller or a plan the policy does not declare.
 */
export function tenantsWithPlanSql(ctx: RlsSqlContext): string {
  const plans = ctx.plans;
  if (plans === undefined) {
    return "";
  }
  const fn = qualified(ctx, PLANS.tenantsWithPlan);
  const type = scopeTypeOf(ctx, rootName(ctx));
  const body = tenantsWithPlanBody(ctx, plans);
  return `-- the caller's tenants that hold a plan: a plan() grantee ANDs <tenant column> = any(array(select this(name))) into the grant
create or replace function ${fn}(p_plan text)
returns setof ${type}
${functionBody(body, body.memo === undefined, true)}
revoke execute on function ${fn}(text) from public, anon;
grant execute on function ${fn}(text) to authenticated;`;
}
