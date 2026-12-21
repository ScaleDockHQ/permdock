import type { ResourceNode } from "../../core/permission-types.ts";
import type { AssuranceRequirement } from "../sql/assured-keys.ts";
import type { RlsSqlContext } from "../sql/context.ts";
import type { Body } from "./helper-bodies.ts";
import type { ShimGrants } from "./shims.ts";

import { rootScope } from "../../core/scopes.ts";
import { partitionsOf, scopeField } from "../../core/tenancy.ts";
import {
  SQL_HELPER_DEFS,
  scopeHelperName,
} from "../../supabase/sql-helpers.ts";
import { configError } from "../core/errors.ts";
import { byKey } from "../shared/compare.ts";
import { scopeTypeOf } from "../sql/columns.ts";
import { permittedIdsHelper } from "../sql/names.ts";
import { qualified, quoteIdent, quoteLiteral } from "../sql/quote.ts";
import { HELPERS } from "../sql/shared.ts";
import {
  ASSURANCE_HELPER,
  subjectIdSql,
  textArraySql,
} from "../sql/subject.ts";
import { functionBody, memoizes } from "./helper-bodies.ts";
import { forUserContext, grantBodies } from "./helpers.ts";
import { memoUserSql } from "./interactive-only.ts";
import { activeTenantSql } from "./set-helpers.ts";

/**
 * The helpers that take a permission key instead of a grant key. Names are part
 * of the SQL contract.
 */
export const PERMISSION_HELPERS: {
  readonly keys: "permission_keys";
  readonly grantKeys: "grant_keys";
  readonly has: string;
  readonly hasFor: string;
} = {
  keys: "permission_keys",
  grantKeys: "grant_keys",
  has: SQL_HELPER_DEFS.hasPermission.name,
  hasFor: SQL_HELPER_DEFS.hasPermissionFor.name,
};

/**
 * `permitted_<scope>_permission_keys(p_id)`: every permission key the subject
 * holds on one instance.
 */
export function permissionKeysHelper(scope: string): string {
  permittedIdsHelper(scope);
  return scopeHelperName(SQL_HELPER_DEFS.permittedPermissionKeys, scope);
}

/**
 * `permitted_<scope>_permission_keys_for(p_user, p_id)`, written in `database`
 * mode.
 */
export function permissionKeysForHelper(scope: string): string {
  permittedIdsHelper(scope);
  return scopeHelperName(SQL_HELPER_DEFS.permittedPermissionKeysFor, scope);
}

/** `permitted_<scope>_ids_by_permission(p_permission)`. */
export function permittedByPermissionHelper(scope: string): string {
  permittedIdsHelper(scope);
  return scopeHelperName(SQL_HELPER_DEFS.permittedIdsByPermission, scope);
}

/**
 * A grant's `requires` as SQL: the subject holds `key` globally, or on the
 * row's instance of a scope that partitions it, through the helpers by
 * permission key, as `requirementCondition` does in process.
 */
export function requiresSql(
  ctx: RlsSqlContext,
  key: string,
  resource: ResourceNode | undefined,
): string {
  const literal = quoteLiteral(key);
  const parts = [
    `(select ${qualified(ctx, PERMISSION_HELPERS.has)}(${literal}))`,
    ...(resource === undefined ? [] : partitionsOf(resource, ctx.scopes)).map(
      (scope) => {
        const field = scopeField(resource, scope, ctx.scopes) ?? scope;
        return `${quoteIdent(field)} = any(array(select ${qualified(ctx, checkName(permittedByPermissionHelper(scope)))}(${literal})))`;
      },
    ),
  ];
  return `(${parts.join(" or ")})`;
}

/**
 * Postgres truncates an identifier past 63 bytes, which would merge two
 * helpers.
 */
export function checkName(name: string): string {
  if (new TextEncoder().encode(name).length > 63) {
    throw configError(
      `PermDock CLI: the helper name ${name} is longer than 63 bytes; use a shorter scope name`,
    );
  }
  return name;
}

const WANTED_KEYS = "(select pdk_f.keys from pdk_f)::text[]";

/**
 * Allows minus denies over one read of the memberships: the allow and deny key
 * lists are read first, and `body` yields `(id, grant_key)` per membership for
 * only those keys, read through `WANTED_KEYS`.
 */
function setIds(body: Body, allow: string, deny: string): Body {
  return {
    sql: `  with pdk_a(grant_key) as materialized (
    ${allow}
  ),
  pdk_d(grant_key) as materialized (
    ${deny}
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
${body.sql}
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d)`,
    vars: body.vars,
  };
}

type KeyRow = readonly [string, string, "allow" | "deny", string, boolean];

function keyRows(grants: ShimGrants): readonly KeyRow[] {
  return [...grants].toSorted(byKey).flatMap(([scope, byPermission]) =>
    Object.entries(byPermission)
      .toSorted(byKey)
      .flatMap(([permission, effects]) =>
        (
          [
            ["allow", effects.allow, false],
            ["deny", effects.deny, false],
            ["allow", effects["conditioned-allow"] ?? [], true],
            ["deny", effects["conditioned-deny"] ?? [], true],
          ] as const
        ).flatMap(([effect, keys, conditioned]) =>
          keys.map((grant): KeyRow => [
            permission,
            scope,
            effect,
            grant,
            conditioned,
          ]),
        ),
      ),
  );
}

function assuranceColumns(
  requirement: AssuranceRequirement | undefined,
): string {
  if (requirement === undefined) {
    return "false, null::text[], null::text[], null::integer";
  }
  return `true, ${textArraySql(requirement.acr)}, ${textArraySql(requirement.amr)}, ${requirement.maxAge === undefined ? "null::integer" : String(requirement.maxAge)}`;
}

/**
 * `<schema>.permission_keys`: one row per permission key, scope, effect and
 * grant key, `conditioned` when the grant carries a row condition. A view, so
 * pg-delta diffs it like a function; every reader of the key map reads it.
 */
function keysView(
  ctx: RlsSqlContext,
  grants: ShimGrants,
  anonExecute: boolean,
  assured: ReadonlyMap<string, AssuranceRequirement>,
): string {
  const view = qualified(ctx, PERMISSION_HELPERS.keys);
  const rows = keyRows(grants);
  const assuring = assured.size > 0;
  const assurance = assuring
    ? "v.assured, v.acr, v.amr, v.max_age"
    : "false as assured, null::text[] as acr, null::text[] as amr, null::integer as max_age";
  let body: string;
  if (rows.length === 0) {
    body =
      "  select null::text as permission, null::text as scope, null::text as effect, null::text as grant_key, null::boolean as conditioned, null::boolean as assured, null::text[] as acr, null::text[] as amr, null::integer as max_age where false";
  } else {
    const grouped = new Map<
      string,
      {
        readonly scope: string;
        readonly effect: "allow" | "deny";
        readonly conditioned: boolean;
        readonly permissions: string[];
      }
    >();
    const tuples: KeyRow[] = [];
    for (const row of rows) {
      const [permission, scope, effect, grant, conditioned] = row;
      if (!assuring && grant === permission) {
        const bucketKey = `${scope}\u0000${effect}\u0000${String(conditioned)}`;
        const entry = grouped.get(bucketKey);
        if (entry === undefined) {
          grouped.set(bucketKey, {
            scope,
            effect,
            conditioned,
            permissions: [permission],
          });
        } else {
          entry.permissions.push(permission);
        }
      } else {
        tuples.push(row);
      }
    }
    const unnestSelects: string[] = [];
    for (const entry of grouped.values()) {
      if (entry.permissions.length < 2) {
        const [only] = entry.permissions;
        if (only !== undefined) {
          tuples.push([
            only,
            entry.scope,
            entry.effect,
            only,
            entry.conditioned,
          ]);
        }
        continue;
      }
      unnestSelects.push(
        `  select u.permission, ${quoteLiteral(entry.scope)}::text as scope, ${quoteLiteral(entry.effect)}::text as effect, u.permission as grant_key, ${String(entry.conditioned)} as conditioned, false as assured, null::text[] as acr, null::text[] as amr, null::integer as max_age\n  from pg_catalog.unnest(array[${entry.permissions.map(quoteLiteral).join(", ")}]::text[]) u(permission)`,
      );
    }
    const selects: string[] = [];
    if (tuples.length > 0) {
      selects.push(
        `  select v.permission, v.scope, v.effect, v.grant_key, v.conditioned, ${assurance}\n  from (values\n    ${tuples
          .map(([permission, scope, effect, grant, conditioned]) => {
            const columns = [permission, scope, effect, grant].map(
              quoteLiteral,
            );
            columns.push(String(conditioned));
            if (assuring) {
              columns.push(
                assuranceColumns(
                  effect === "allow" && conditioned
                    ? assured.get(grant)
                    : undefined,
                ),
              );
            }
            return `(${columns.join(", ")})`;
          })
          .join(
            ",\n    ",
          )}\n  ) v(permission, scope, effect, grant_key, conditioned${assuring ? ", assured, acr, amr, max_age" : ""})`,
      );
    }
    selects.push(...unnestSelects);
    body = selects.join("\n  union all\n");
  }
  return `-- every grant key a permission key reaches per scope and effect; conditioned marks a grant with a row condition, assured one whose only condition is the caller's sign-in assurance (acr, amr, max_age)
create or replace view ${view} with (security_invoker = true) as
${body};
revoke all on table ${view} from anon, authenticated, public;
grant select on table ${view} to ${anonExecute ? "anon, authenticated" : "authenticated"};`;
}

function grantsFunction(
  ctx: RlsSqlContext,
  renamed: Readonly<Record<string, string>>,
  anonExecute: boolean,
  assured: boolean,
): string {
  const fn = qualified(ctx, PERMISSION_HELPERS.grantKeys);
  const view = qualified(ctx, PERMISSION_HELPERS.keys);
  const current =
    Object.keys(renamed).length === 0
      ? "p_permission"
      : `coalesce(${quoteLiteral(JSON.stringify(renamed))}::jsonb ->> p_permission, p_permission)`;
  const filter = assured
    ? `
    and k.effect = pg_catalog.replace(pg_catalog.replace(p_effect, 'conditioned-', ''), 'assured-', '')
    and k.conditioned = (p_effect in ('conditioned-allow', 'conditioned-deny', 'assured-allow'))
    and (p_effect <> 'conditioned-allow' or not k.assured)
    and (p_effect <> 'assured-allow' or (k.assured and ${qualified(ctx, ASSURANCE_HELPER)}(k.acr, k.amr, k.max_age)))`
    : `
    and k.effect = pg_catalog.replace(p_effect, 'conditioned-', '')
    and k.conditioned = (p_effect in ('conditioned-allow', 'conditioned-deny'))`;
  return `-- the grant keys a permission key reaches on one scope: its unconditional allows, with p_effect 'deny' every deny, and with 'conditioned-allow' or 'conditioned-deny' the allows or denies that carry a row condition${assured ? ", and with 'assured-allow' the allows whose only condition is a sign-in assurance the caller's token meets" : ""}
create or replace function ${fn}(p_permission text, p_scope text, p_effect text default 'allow')
returns setof text
language plpgsql
stable
set search_path = ''
as $$
begin
  return query
  select k.grant_key
  from ${view} k
  where k.scope = p_scope
    and k.permission = ${current}${filter};
end;
$$;
${grantsSql(fn, "text, text, text", anonExecute)}`;
}

export function grantsSql(
  fn: string,
  args: string,
  anonExecute: boolean,
): string {
  return anonExecute
    ? `revoke execute on function ${fn}(${args}) from public;
grant execute on function ${fn}(${args}) to anon, authenticated;`
    : `revoke execute on function ${fn}(${args}) from public, anon;
grant execute on function ${fn}(${args}) to authenticated;`;
}

export function definerSql(
  fn: string,
  params: string,
  returns: string,
  sql: string,
  parallelSafe: boolean,
): string {
  return `create or replace function ${fn}(${params})
returns ${returns}
language sql
stable
security definer
cost 1000${returns.startsWith("setof") ? "\nrows 10" : ""}${parallelSafe ? "\nparallel safe" : ""}
set search_path = ''
as $$
${sql}
$$;`;
}

function keysFunction(
  fn: string,
  params: string,
  body: Body,
  access: string,
  parallelSafe: boolean,
): string {
  return `create or replace function ${fn}(${params})
returns setof text
${functionBody(body, parallelSafe, false, true).replace("set search_path = ''", "set search_path = ''\nset jit = off")}
${access}`;
}

/**
 * The permission-key forms of the helpers: `grant_keys`, which maps a
 * permission key to the grant keys of its unconditional allows on a scope (or
 * every deny key, or the conditioned allow or deny keys),
 * `permdock_has_permission(p_permission)` and one
 * `permitted_<scope>_ids_by_permission(p_permission)` per scope, plus their
 * `_for(p_user, ...)` forms in `database` mode. They answer with the
 * unconditional allows minus any deny, so a permission whose allows all carry a
 * row condition answers nothing. The
 * `permitted_<scope>_ids_by_permission(p_permission, p_conditioned)` overload
 * with `true` also lists the instances a conditioned allow reaches and
 * subtracts only unconditional denies, leaving the row condition to the caller,
 * as `permittedIds(..., { conditioned: true })` does in process.
 */
export function permissionHelpersSql(
  ctx: RlsSqlContext,
  grants: ShimGrants,
  renamed: Readonly<Record<string, string>>,
  anonExecute: boolean,
  assured: ReadonlyMap<string, AssuranceRequirement> = new Map(),
): string {
  const assuring = assured.size > 0;
  const parallel = !memoizes(ctx);
  const definer = (
    fn: string,
    params: string,
    returns: string,
    sql: string,
  ): string => definerSql(fn, params, returns, sql, parallel);
  const keys = qualified(ctx, PERMISSION_HELPERS.grantKeys);
  const allowKeys = (scope: string, user: string): string =>
    assuring && user === ""
      ? `(select a.grant_key from ${keys}(p_permission, ${quoteLiteral(scope)}) a(grant_key) union all select a.grant_key from ${keys}(p_permission, ${quoteLiteral(scope)}, 'assured-allow') a(grant_key)) g(grant_key)`
      : `${keys}(p_permission, ${quoteLiteral(scope)}) g(grant_key)`;
  const denyKeys = (scope: string): string =>
    `${keys}(p_permission, ${quoteLiteral(scope)}, 'deny') g(grant_key)`;
  const has = (helper: string, user: string): string =>
    `  select exists (select 1 from ${allowKeys("global", user)} where ${helper}(${user}g.grant_key))
    and not exists (select 1 from ${denyKeys("global")} where ${helper}(${user}g.grant_key))`;
  // One read of the caller's memberships answers every grant key: the set body
  // yields (id, grant_key) per membership, so no grant key calls a helper.
  const keyList = (
    scope: string,
    user: string,
    effect: string,
    conditioned?: string,
  ) =>
    conditioned === undefined
      ? effect === "allow"
        ? `select g.grant_key from ${allowKeys(scope, user)}`
        : `select g.grant_key from ${denyKeys(scope)}`
      : `select g.grant_key from ${keys}(p_permission, ${quoteLiteral(scope)}, ${quoteLiteral(conditioned)}) g(grant_key)\n    where p_conditioned`;
  const ids = (body: Body, scope: string, user: string): Body =>
    setIds(body, keyList(scope, user, "allow"), keyList(scope, user, "deny"));
  const conditionedIds = (body: Body, scope: string, user: string): Body =>
    setIds(
      body,
      `${keyList(scope, user, "allow")}\n    union all\n    ${keyList(scope, user, "allow", "conditioned-allow")}`,
      `${keyList(scope, user, "deny")}\n    except\n    ${keyList(scope, user, "deny", "conditioned-deny")}`,
    );
  const byPermission = (
    fn: string,
    params: string,
    scope: string,
    user: string,
    conditioned: boolean,
  ): string => {
    const type = scopeTypeOf(ctx, scope);
    const returns = `setof ${type}`;
    const bodies = grantBodies({
      ...(user === "" ? ctx : forUserContext(ctx)),
      grantSet: true,
      grantKeys: WANTED_KEYS,
    }).ids(scope);
    const effective =
      user !== "" && !bodies.sql.includes("p_user")
        ? {
            ...bodies,
            sql: bodies.sql.replace(
              "where false",
              "where p_user is not null and false",
            ),
          }
        : bodies;
    const base = (conditioned ? conditionedIds : ids)(effective, scope, user);
    const body: Body =
      user === "" && memoizes(ctx)
        ? {
            ...base,
            memo: {
              type,
              scope: conditioned ? `by_perm_c_${scope}` : `by_perm_${scope}`,
              user: memoUserSql(ctx, subjectIdSql(ctx)),
              key: conditioned
                ? "coalesce(p_permission, '') || '|' || coalesce(p_conditioned, false)::text"
                : "coalesce(p_permission, '')",
              ...(ctx.memo === undefined ? {} : { api: ctx.memo }),
              ...(ctx.memoSpan === undefined ? {} : { span: ctx.memoSpan }),
            },
          }
        : base;
    return `create or replace function ${fn}(${params})
returns ${returns}
${functionBody(body, body.memo === undefined && parallel, true)}`;
  };
  const keysBody = (
    scope: string,
    bodies: { readonly has: Body; readonly ids: (scope: string) => Body },
    caller: boolean,
  ): Body => {
    const allows = new Set(
      (["global", scope] as const).flatMap((at) =>
        Object.entries(grants.get(at) ?? {}).flatMap(([key, effects]) =>
          effects.allow.length > 0 ? [key] : [],
        ),
      ),
    );
    if (allows.size === 0) {
      return { sql: "  select null::text where false", vars: [] };
    }
    const hasBody = bodies.has;
    const idsBody = bodies.ids(scope);
    return {
      sql: `  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from ${qualified(ctx, PERMISSION_HELPERS.keys)} k
    where ${assuring && caller ? `(not k.conditioned or (k.assured and ${qualified(ctx, ASSURANCE_HELPER)}(k.acr, k.amr, k.max_age)))` : "not k.conditioned"} and k.scope in ('global', ${quoteLiteral(scope)})
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
    where p_keys is null or pdk_m.key in (select ${Object.keys(renamed).length === 0 ? "k.key" : `coalesce(${quoteLiteral(JSON.stringify(renamed))}::jsonb ->> k.key, k.key)`} from pg_catalog.unnest(p_keys) k(key))
  ),
  pdk_g as (
${hasBody.sql}
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
${idsBody.sql}
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = ${quoteLiteral(scope)} and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select distinct pdk_h.key
  from pdk_h
  group by pdk_h.key, pdk_h.scope
  having bool_or(pdk_h.effect = 'allow') and not bool_or(pdk_h.effect = 'deny')
  order by 1`,
      vars: [...new Set([...hasBody.vars, ...idsBody.vars])],
    };
  };
  const keysWrapper = (
    fn: string,
    params: string,
    callArgs: string,
    access: string,
    securityInvoker: boolean,
  ): string => `create or replace function ${fn}(${params})
returns setof text
language sql
stable
${securityInvoker ? "security invoker" : "security definer"}
cost 1000${parallel ? "\nparallel safe" : ""}
set search_path = ''
as $$
  select ${fn}(${callArgs})
$$;
${access}`;
  const chunks = [
    keysView(ctx, grants, anonExecute, assured),
    grantsFunction(ctx, renamed, anonExecute, assuring),
    `-- the helpers by permission key: unconditional allows minus any deny
${definer(
  qualified(ctx, PERMISSION_HELPERS.has),
  "p_permission text",
  "boolean",
  has(qualified(ctx, HELPERS.has), ""),
)}
${grantsSql(qualified(ctx, PERMISSION_HELPERS.has), "text", anonExecute)}`,
  ];
  for (const scope of ctx.scopes) {
    const fn = qualified(
      ctx,
      checkName(permittedByPermissionHelper(scope.name)),
    );
    chunks.push(`${byPermission(fn, "p_permission text", scope.name, "", false)}
${grantsSql(fn, "text", anonExecute)}`);
    const keysFn = qualified(ctx, checkName(permissionKeysHelper(scope.name)));
    const type = scopeTypeOf(ctx, scope.name);
    const caller = grantBodies({ ...ctx, grantSet: true });
    chunks.push(`-- the permission keys the caller holds on one ${scope.name}: what permdock_has_permission or permitted_${scope.name}_ids_by_permission answers for each key, in one call
${keysFunction(
  keysFn,
  `p_id ${type}, p_keys text[]`,
  keysBody(scope.name, caller, true),
  grantsSql(keysFn, `${type}, text[]`, anonExecute),
  parallel,
)}
${keysWrapper(
  keysFn,
  `p_id ${type}`,
  "p_id, null::text[]",
  grantsSql(keysFn, type, anonExecute),
  true,
)}`);
    if (rootScope(ctx.scopes) === scope.name) {
      const activeName = checkName(
        `${permissionKeysHelper(scope.name)}_active`,
      );
      const active = qualified(ctx, activeName);
      chunks.push(`-- which of p_keys the caller holds on the tenant the token names
create or replace function ${active}(p_keys text[])
returns setof text
language sql
stable
security invoker
cost 1000${parallel ? "\nparallel safe" : ""}
set search_path = ''
as $$
  select ${keysFn}(${activeTenantSql(ctx, type)}, p_keys)
$$;
${grantsSql(active, "text[]", anonExecute)}`);
    }
    chunks.push(`-- with p_conditioned true, also the instances a conditioned allow reaches, minus only unconditional denies: the caller applies the row condition
${byPermission(fn, "p_permission text, p_conditioned boolean", scope.name, "", true)}
${grantsSql(fn, "text, boolean", anonExecute)}`);
  }
  if (ctx.authorize !== "database") {
    return `${chunks.join("\n\n")}\n`;
  }
  const user = ctx.dialect === "supabase" ? "uuid" : "text";
  const revoke = (fn: string): string =>
    `revoke execute on function ${fn}(${user}, text) from public, anon, authenticated;`;
  const hasFor = qualified(ctx, PERMISSION_HELPERS.hasFor);
  chunks.push(`-- the same for a user the caller names; no client role may execute them
${definer(
  hasFor,
  `p_user ${user}, p_permission text`,
  "boolean",
  has(qualified(ctx, HELPERS.hasFor), "p_user, "),
)}
${revoke(hasFor)}`);
  for (const scope of ctx.scopes) {
    const fn = qualified(
      ctx,
      checkName(`${permittedByPermissionHelper(scope.name)}_for`),
    );
    chunks.push(`${byPermission(fn, `p_user ${user}, p_permission text`, scope.name, "p_user, ", false)}
${revoke(fn)}`);
    chunks.push(`${byPermission(fn, `p_user ${user}, p_permission text, p_conditioned boolean`, scope.name, "p_user, ", true)}
revoke execute on function ${fn}(${user}, text, boolean) from public, anon, authenticated;`);
    const keysFor = qualified(
      ctx,
      checkName(permissionKeysForHelper(scope.name)),
    );
    const type = scopeTypeOf(ctx, scope.name);
    const named = grantBodies({ ...forUserContext(ctx), grantSet: true });
    chunks.push(`${keysFunction(
      keysFor,
      `p_user ${user}, p_id ${type}, p_keys text[]`,
      keysBody(scope.name, named, false),
      `revoke execute on function ${keysFor}(${user}, ${type}, text[]) from public, anon, authenticated;`,
      parallel,
    )}
${keysWrapper(
  keysFor,
  `p_user ${user}, p_id ${type}`,
  "p_user, p_id, null::text[]",
  `revoke execute on function ${keysFor}(${user}, ${type}) from public, anon, authenticated;`,
  false,
)}`);
  }
  return `${chunks.join("\n\n")}\n`;
}
