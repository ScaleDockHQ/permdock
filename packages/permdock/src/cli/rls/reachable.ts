import type { Policy } from "../../core/policy-types.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { listPermissions } from "../../core/permission-registry.ts";
import { reachRequirements } from "../../core/reach.ts";
import { rootScope } from "../../core/scopes.ts";
import {
  SQL_HELPER_DEFS,
  scopeHelperName,
} from "../../supabase/sql-helpers.ts";
import { scopeTypeOf } from "../sql/columns.ts";
import { memberIdsHelper } from "../sql/names.ts";
import { qualified, quoteLiteral } from "../sql/quote.ts";
import {
  checkName,
  definerSql,
  grantsSql,
  PERMISSION_HELPERS,
  permittedByPermissionHelper,
} from "./permission-keys.ts";

/** `reachable_<scope>_ids_by_permission(p_permission)`. */
export function reachableByPermissionHelper(scope: string): string {
  return scopeHelperName(SQL_HELPER_DEFS.reachableIdsByPermission, scope);
}

/**
 * `reachable_<root>_ids_by_permission(p_permission)`: the root scope ids where
 * the caller could hold `p_permission` on some row. That is what a role allows
 * there with or without a row condition, plus what a share, a relation or
 * `authenticated()` gives once the caller holds the grant's `requires` there
 * (`reachRequirements`). A ceiling to mint credentials against, such as
 * better-supabase's API key scope check, never an access check. Supabase only;
 * `undefined` without a root scope.
 */
export function reachableHelperSql(
  ctx: RlsSqlContext,
  policy: Policy,
  anonExecute: boolean,
): string | undefined {
  const root = rootScope(ctx.scopes);
  if (root === undefined || ctx.dialect !== "supabase") {
    return undefined;
  }
  const byPermission = qualified(
    ctx,
    checkName(permittedByPermissionHelper(root)),
  );
  const has = qualified(ctx, PERMISSION_HELPERS.has);
  const held = (key: string): string => {
    const literal = quoteLiteral(key);
    return `((select ${has}(${literal})) or m.id in (select ${byPermission}(${literal})))`;
  };
  const branches = listPermissions(policy.permissions).flatMap((permission) => {
    const sets = reachRequirements(policy, permission.key);
    if (sets.length === 0) {
      return [];
    }
    const any = sets.some((set) => set.length === 0)
      ? "true"
      : sets
          .map((set) => {
            const parts = set.map(held);
            return parts.length === 1
              ? parts.join("")
              : `(${parts.join(" and ")})`;
          })
          .join("\n      or ");
    return [`(p_permission = ${quoteLiteral(permission.key)} and (${any}))`];
  });
  const roles = `  select r.id from ${byPermission}(p_permission, true) r(id)`;
  const body =
    branches.length === 0
      ? roles
      : `${roles}
  union
  select m.id from ${qualified(ctx, memberIdsHelper(root))}() m(id)
  where ${branches.join("\n    or ")}`;
  const fn = qualified(ctx, checkName(reachableByPermissionHelper(root)));
  return `-- the ${root} ids where the caller could hold a permission on some row: a role's allow with or without a row condition, or a share, a relation or authenticated() once the caller holds the grant's requires there; a ceiling to mint API keys against, never an access check
${definerSql(fn, "p_permission text", `setof ${scopeTypeOf(ctx, root)}`, body, false)}
${grantsSql(fn, "text", anonExecute)}`;
}
