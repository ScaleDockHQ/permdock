import type { RlsSqlContext } from "../sql/context.ts";
import type { RlsTenantAuthentication } from "../types-rls.ts";

import { isRecord } from "../../core/compact.ts";
import { configError } from "../core/errors.ts";
import { qualified, quoteIdent, quoteQualified } from "../sql/quote.ts";
import { rootName } from "../sql/shared.ts";
import { subjectClaimSql, ASSURANCE_HELPER } from "../sql/subject.ts";

const COLUMNS = ["tenant", "aal", "amr", "maxAge", "sso"] as const;

/**
 * `rls.tenantAuthentication` as the context carries it, or a refusal: a table
 * name, a `tenant` column and only the `supabase` dialect, whose tokens carry
 * `aal` and `amr`.
 */
export function resolveTenantAuthentication(
  setting: unknown,
  dialect: RlsSqlContext["dialect"],
): RlsTenantAuthentication | undefined {
  if (setting === undefined) {
    return undefined;
  }
  const shape =
    "rls.tenantAuthentication must be { table, columns: { tenant, aal?, amr?, maxAge?, sso? } }";
  if (!isRecord(setting)) {
    throw configError(`PermDock CLI: ${shape}`);
  }
  const { table, columns } = setting;
  if (typeof table !== "string" || table === "" || !isRecord(columns)) {
    throw configError(`PermDock CLI: ${shape}`);
  }
  const known: ReadonlySet<string> = new Set(COLUMNS);
  for (const key of Object.keys(columns)) {
    if (!known.has(key)) {
      throw configError(
        `PermDock CLI: rls.tenantAuthentication.columns.${key} is not a column this reads (${COLUMNS.join(", ")})`,
      );
    }
  }
  for (const key of COLUMNS) {
    const value = columns[key];
    if (
      (key === "tenant" || value !== undefined) &&
      (typeof value !== "string" || value === "")
    ) {
      throw configError(
        `PermDock CLI: rls.tenantAuthentication.columns.${key} must be a column name`,
      );
    }
  }
  if (dialect !== "supabase") {
    throw configError(
      `PermDock CLI: rls.tenantAuthentication reads aal, amr and iss from the token, which only the supabase dialect carries (got ${dialect}); enforce it in the application`,
    );
  }
  // SAFETY: the table and every column were checked above.
  return setting as unknown as RlsTenantAuthentication;
}

function col(name: string | undefined, type: string): string {
  return name === undefined ? `null::${type}` : `ta.${quoteIdent(name)}`;
}

/**
 * The tenant's rule as a boolean over its settings row `ta`: true when the
 * token meets every column that is set.
 */
function metSql(ctx: RlsSqlContext, rule: RlsTenantAuthentication): string {
  const { columns } = rule;
  const aal =
    columns.aal === undefined
      ? "null::text[]"
      : `case when ta.${quoteIdent(columns.aal)} is null then null else array[ta.${quoteIdent(columns.aal)}]::text[] end`;
  const assurance = `coalesce((select ${qualified(ctx, ASSURANCE_HELPER)}(${aal}, ${col(columns.amr, "text[]")}, ${col(columns.maxAge, "integer")})), false)`;
  if (columns.sso === undefined) {
    return assurance;
  }
  const sso = `ta.${quoteIdent(columns.sso)}`;
  const issuer = `coalesce(${subjectClaimSql(ctx, "iss")}, '')`;
  return `(${assurance} and (${sso} is null or cardinality(${sso}) = 0 or ${issuer} = any(${sso})))`;
}

/**
 * The filter a helper that reads memberships adds on the tenant a membership
 * belongs to: false when the tenant has a rule the token does not meet. A read
 * that fails makes the helper fail, which denies. `undefined` without
 * `rls.tenantAuthentication` or without a tenant expression to compare.
 */
export function tenantAuthenticationSql(
  ctx: RlsSqlContext,
  tenantSql: string | undefined,
): string | undefined {
  const rule = ctx.tenantAuthentication;
  if (rule === undefined || tenantSql === undefined) {
    return undefined;
  }
  return `not exists (
      select 1 from ${quoteQualified(rule.table)} ta
      where ta.${quoteIdent(rule.columns.tenant)}::text = (${tenantSql})::text
        and not ${metSql(ctx, rule)}
    )`;
}

/**
 * The expression for the tenant a membership row belongs to: its tenant column,
 * or for a root-scope membership its own id column.
 */
export function membershipTenantSql(
  ctx: RlsSqlContext,
  scope: string,
  tenantColumn: string | undefined,
  idColumn: string,
): string | undefined {
  const column =
    tenantColumn ?? (scope === rootName(ctx) ? idColumn : undefined);
  return column === undefined ? undefined : `m.${quoteIdent(column)}`;
}
