import type { RlsSqlContext } from "../sql/context.ts";
import type { Body } from "./helper-bodies.ts";

import { activeInstancesSql, grantPermissionSql } from "../sql/active.ts";
import { scopeTypeOf } from "../sql/columns.ts";
import {
  idArrayHelper,
  managedIdsForHelper,
  managedIdsHelper,
  managedRowsHelper,
  permittedForHelper,
} from "../sql/names.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteTable,
} from "../sql/quote.ts";
import { rootName } from "../sql/shared.ts";
import { subjectIdSql } from "../sql/subject.ts";
import { functionBody, memoizes, sqlBody } from "./helper-bodies.ts";
import { memoUserSql } from "./interactive-only.ts";

function executeGrants(fn: string, args: string, anonExecute: boolean): string {
  return anonExecute
    ? `revoke execute on function ${fn}(${args}) from public;\ngrant execute on function ${fn}(${args}) to anon, authenticated;`
    : `revoke execute on function ${fn}(${args}) from public, anon;\ngrant execute on function ${fn}(${args}) to authenticated;`;
}

/**
 * Body of `managed_<root>_ids(p_grant)` (or its `_for` form when `forUser` is
 * true): root ids whose managing-scope column matches a managing-scope id the
 * grant reaches, minus suspended roots and suspended managing instances.
 */
export function managedIdsBody(
  ctx: RlsSqlContext,
  forUser: boolean,
): Body | undefined {
  const manages = ctx.manages;
  if (manages === undefined || manages.length === 0) {
    return undefined;
  }
  const root = rootName(ctx);
  if (root === undefined) {
    return undefined;
  }
  const rootType = scopeTypeOf(ctx, root);
  const branches = manages.map((entry) => {
    const idCol = `t.${quoteIdent(entry.id)}`;
    const partnerCol = `t.${quoteIdent(entry.column)}`;
    const permitted = forUser
      ? `array(select ${qualified(ctx, permittedForHelper(entry.scope))}(p_user, p_grant))`
      : `${qualified(ctx, idArrayHelper(entry.scope))}(p_grant)`;
    const active = activeInstancesSql(
      ctx,
      root,
      () => idCol,
      grantPermissionSql("p_grant"),
    );
    const where = [`${partnerCol} = any(${permitted})`, ...active].join(
      "\n    and ",
    );
    return `  select ${idCol}\n  from ${quoteTable(entry.table)} t\n  where ${where}`;
  });
  const base = sqlBody(branches.join("\n  union\n"));
  if (forUser || !memoizes(ctx)) {
    return base;
  }
  return {
    ...base,
    memo: {
      type: rootType,
      scope: `managed_${root}`,
      user: memoUserSql(ctx, subjectIdSql(ctx)),
      ...(ctx.memo === undefined ? {} : { api: ctx.memo }),
      ...(ctx.memoSpan === undefined ? {} : { span: ctx.memoSpan }),
    },
  };
}

/**
 * `managed_<root>_ids(p_grant)` and, when `rls.manages.<scope>.columns` is
 * configured, `managed_<root>_rows(p_grant)`. Neither may be called from a
 * tenant-table policy (doctor PD146).
 */
export function managedHelpersSql(
  ctx: RlsSqlContext,
  anonExecute: boolean,
): string {
  const body = managedIdsBody(ctx, false);
  const root = rootName(ctx);
  if (body === undefined || root === undefined) {
    return "";
  }
  const rootType = scopeTypeOf(ctx, root);
  const idsName = managedIdsHelper(root);
  const idsFn = qualified(ctx, idsName);
  const chunks = [
    `-- ${root} ids managed by a managing-scope grant; never call from a tenant-table policy
create or replace function ${idsFn}(p_grant text)
returns setof ${rootType}
${functionBody(body, !memoizes(ctx), true)}
${executeGrants(idsFn, "text", anonExecute)}`,
  ];
  const rowsEntry = ctx.manages?.find((entry) => entry.columns !== undefined);
  if (rowsEntry?.columns !== undefined) {
    const rowsFn = qualified(ctx, managedRowsHelper(root));
    const parallel = memoizes(ctx) ? "" : "\nparallel safe";
    const pairs = rowsEntry.columns
      .map((col) => `${quoteLiteral(col)}, t.${quoteIdent(col)}`)
      .join(", ");
    chunks.push(
      `-- metadata-only read of managed ${root} rows: returns only the configured columns
create or replace function ${rowsFn}(p_grant text)
returns setof jsonb
language sql
stable
security definer${parallel}
set search_path = ''
as $$
  select jsonb_build_object(${pairs})
  from ${quoteTable(rowsEntry.table)} t
  where t.${quoteIdent(rowsEntry.id)} = any(array(select ${idsFn}(p_grant)))
$$;
${executeGrants(rowsFn, "text", anonExecute)}`,
    );
  }
  return chunks.join("\n\n");
}

/** `managed_<root>_ids_for(p_user, p_grant)` in `database` mode. */
export function managedForUserSql(ctx: RlsSqlContext): string {
  if (ctx.authorize !== "database") {
    return "";
  }
  const body = managedIdsBody(ctx, true);
  const root = rootName(ctx);
  if (body === undefined || root === undefined) {
    return "";
  }
  const rootType = scopeTypeOf(ctx, root);
  const userType = ctx.dialect === "supabase" ? "uuid" : "text";
  const fn = qualified(ctx, managedIdsForHelper(root));
  return `create or replace function ${fn}(p_user ${userType}, p_grant text)
returns setof ${rootType}
${functionBody(body, !memoizes(ctx), true)}
revoke execute on function ${fn}(${userType}, text) from public, anon, authenticated;`;
}
