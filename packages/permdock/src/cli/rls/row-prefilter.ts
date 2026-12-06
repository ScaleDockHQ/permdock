import type { CompiledBranch } from "../sql/compile.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { rootScope } from "../../core/scopes.ts";
import { wrapSql } from "../sql/clauses.ts";
import { qualified, quoteIdent, quoteLiteral } from "../sql/quote.ts";
import { accessSql } from "./helpers.ts";
import { checkName, permittedByPermissionHelper } from "./permission-keys.ts";

/**
 * The permission keys whose row set may be led by the caller's tenants, each
 * with the access terms of its global-role allows. An empty list means every
 * allow is a root-scope role on the tenant column.
 */
export type TenantLed = ReadonlyMap<string, readonly string[]>;

function leadsWith(access: string, term: string): boolean {
  return access === term || access.startsWith(`${wrapSql(term)} and `);
}

/**
 * The keys of `branches` whose every allow starts with a root-scope role's
 * tenant term on `column`, or with a global role's `permdock_has` term. Such an
 * allow reaches only rows of a tenant in `permitted_<root>_ids_by_permission(p,
 * true)`, unless the caller holds one of the global terms, so a leading `column
 * = any(...)` keeps the set unchanged. A key with any other allow (a relation,
 * a condition on the subject, a `via` table, `anyone`) is left out and reads
 * the whole table as before.
 */
export function tenantLedKeys(
  ctx: RlsSqlContext,
  branches: ReadonlyMap<string, readonly CompiledBranch[]>,
  column: string | undefined,
  resource: string,
): TenantLed {
  const root = rootScope(ctx.scopes);
  const out = new Map<string, readonly string[]>();
  if (
    root === undefined ||
    column === undefined ||
    ctx.vias?.[resource] !== undefined
  ) {
    return out;
  }
  for (const [key, list] of branches) {
    const allows = list.filter((branch) => branch.effect === "allow");
    const globals: string[] = [];
    let tenant = false;
    const fits = allows.every((branch) => {
      if (branch.grantKey === undefined || branch.access === undefined) {
        return false;
      }
      if (
        leadsWith(branch.access, accessSql(ctx, root, branch.grantKey, column))
      ) {
        tenant = true;
        return true;
      }
      const global = accessSql(ctx, "global", branch.grantKey, undefined);
      if (leadsWith(branch.access, global)) {
        globals.push(global);
        return true;
      }
      return false;
    });
    if (fits && tenant) {
      out.set(key, [...new Set(globals)]);
    }
  }
  return out;
}

/**
 * True for a key the set leads with its tenants: one of `led`, unless the
 * caller holds one of that key's global terms. Built from parameters and
 * uncorrelated sub-selects only, so Postgres evaluates it once as a one-time
 * filter and skips the branch it rules out.
 */
export function ledSql(led: TenantLed): string {
  const arms = [...led.keys()].toSorted().map((key) => {
    const globals = led.get(key) ?? [];
    const then =
      globals.length === 0
        ? "true"
        : `not coalesce(${globals.join(" or ")}, false)`;
    return `when ${quoteLiteral(key)} then ${then}`;
  });
  return `coalesce(case p_permission ${arms.join(" ")} else false end, false)`;
}

/**
 * `<row>.<column> = any(array(select
 * permitted_<root>_ids_by_permission(p_permission, true)))`: the tenants where
 * any allow of the permission reaches, an index condition on the tenant
 * column.
 */
export function tenantPrefilterSql(
  ctx: RlsSqlContext,
  row: string,
  column: string,
): string {
  const root = rootScope(ctx.scopes) ?? "";
  const tenants = qualified(ctx, checkName(permittedByPermissionHelper(root)));
  return `${row}.${quoteIdent(column)} = any(array(select ${tenants}(p_permission, true)))`;
}
