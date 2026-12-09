import type { SqlMembershipSource } from "../../supabase/sources.ts";
import type { RlsSqlContext } from "../sql/context.ts";
import type { Body } from "./helper-bodies.ts";

import { scopeColumn } from "../../conditions/compile.ts";
import { compactMembershipsSql } from "../../core/membership-claim-sql.ts";
import { activeMembershipSql } from "../sql/active.ts";
import {
  isTeamScope,
  memberForHelper,
  memberForSources,
  memberIdsHelper,
  memberOfHelper,
  memberRoleOf,
  scopeSources,
  scopeTable,
} from "../sql/names.ts";
import {
  helperSchema,
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { rootName, signedIn } from "../sql/shared.ts";
import {
  keyTenantSql,
  subjectClaimJsonSql,
  subjectIdSql,
} from "../sql/subject.ts";
import { serviceKeyMemberSql } from "./api-keys.ts";
import {
  claimKeptLines,
  claimTenant,
  disabledColumn,
  functionBody,
  memberColumn,
  sourceFilters,
  sourceIdOf,
  sourceRows,
  sourcesBodyOf,
  sourcesKeep,
  memoizes,
  sqlBody,
} from "./helper-bodies.ts";
import { instancesActive, keyTenantLine, userActive } from "./helper-rows.ts";
import { memoUserSql } from "./interactive-only.ts";
import { supportNarrowSql } from "./support-tenant.ts";
import { membershipTenantSql } from "./tenant-authentication.ts";

/**
 * The memo key of `member_<scope>_ids()`: the request's whole claims, so an API
 * key, a delegation or any other claim the rows read gets its own entry.
 */
const MEMBER_MEMO_KEY = `'member:' || md5(coalesce(current_setting('request.jwt.claims', true), ''))`;

/**
 * The body of `member_<scope>_ids()`: instances of `scope` the subject holds a
 * live membership of, with any role. Not narrowed to the active tenant, and no
 * cascade: a membership of a child scope is not one of its parent.
 */
function memberBody(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
  roles?: string,
  plan?: string,
): Body {
  if (ctx.authorize !== "database") {
    return sqlBody(`  select distinct (m ->> 'id')::${type}
  from (select ${membershipClaim(ctx)} as v) pdk_c
  cross join lateral jsonb_array_elements(
    case jsonb_typeof(pdk_c.v) when 'array' then pdk_c.v when 'object' then ${compactMembershipsSql("pdk_c.v")} else '[]'::jsonb end
  ) m
  where ${signedIn(ctx)}
    and m ->> 'scope' = ${quoteLiteral(scope)}
    and m ->> 'id' is not null${keyTenantLine(ctx, scope, claimTenant(ctx, scope))}
    and jsonb_typeof(m -> 'roles') = 'array'
    and jsonb_array_length(m -> 'roles') > 0${roles === undefined ? "" : `\n    and (m -> 'roles') ?| ${roles}`}${plan === undefined ? "" : `\n    and jsonb_typeof(m -> 'plans') = 'array'\n    and (m -> 'plans') ? ${plan}`}
    and case jsonb_typeof(m -> 'expires_at')
      when 'number' then (m ->> 'expires_at')::numeric > extract(epoch from now())
      else true
    end${[
      ...claimKeptLines(ctx, "    "),
      ...userActive(ctx, "    "),
      ...instancesActive(
        ctx,
        scope,
        (name) =>
          name === scope
            ? `m ->> 'id'`
            : `m -> 'within' ->> ${quoteLiteral(name)}`,
        "    ",
      ),
    ]
      .map((line) => `\n${line}`)
      .join("")}`);
  }
  return memberRowsBody(
    ctx,
    scope,
    type,
    subjectIdSql(ctx),
    scopeSources(ctx, scope),
    true,
    roles,
  );
}

/**
 * `memberBody` for `rls.plans`: with `plan`, only memberships whose `plans`
 * claim entry holds that plan (`jwt` mode; `database` mode reads the plans
 * table on top of the plain rows).
 */
export function memberBodyFor(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
  options: { readonly plan?: string },
): Body {
  return memberBody(ctx, scope, type, undefined, options.plan);
}

/**
 * The membership rows of `user` for `scope`, from the sources or else the
 * mapped table, with the same expiry and suspension filters either way.
 */
function memberRowsBody(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
  user: string,
  sources: readonly SqlMembershipSource[],
  keyed = false,
  roles?: string,
): Body {
  if (sources.length > 0) {
    const narrow = keyed
      ? keyTenantLine(ctx, scope, sourceIdOf(scope)(rootName(ctx)))
      : "";
    return sourcesBodyOf(
      `  select distinct (ms.id)::${type}
  from (
${sourceRows(sources)}
  ) ms
  where ${signedIn(ctx, user)}
    and ms.scope = ${quoteLiteral(scope)}
    and jsonb_typeof(ms.roles) = 'array'
    and jsonb_array_length(ms.roles) > 0${roles === undefined ? "" : `\n    and ms.roles ?| ${roles}`}${narrow}${sourceFilters(ctx, scope, user, undefined, sourcesKeep(sources))}`,
      sources,
      user,
    );
  }
  const mapped = scopeTable(ctx, scope);
  if (mapped === undefined) {
    return sqlBody(
      `  select null::${type} where false -- no ${scope} memberships table configured`,
    );
  }
  const { table, column, tenantColumn } = mapped;
  const role = memberRoleOf(table, "m", "  ");
  const lines = [
    `  select distinct ${memberColumn(column)}::${type}`,
    `  from ${quoteQualified(table.table)} m${role.join}`,
    `  where ${memberColumn(table.user)} = ${user}`,
    `    and ${role.through === undefined && !role.lateral ? memberColumn(role.column) : role.sql} is not null`,
  ];
  if (roles !== undefined) {
    lines.push(
      `    and (${role.through === undefined && !role.lateral ? memberColumn(role.column) : role.sql})::text = any(${roles})`,
    );
  }
  const narrow = keyed
    ? keyTenantSql(
        ctx,
        tenantColumn === undefined ? undefined : memberColumn(tenantColumn),
      )
    : undefined;
  if (narrow !== undefined) {
    lines.push(`    and ${narrow}`);
  }
  const support = keyed
    ? supportNarrowSql(
        ctx,
        scope,
        membershipTenantSql(ctx, scope, tenantColumn, column),
      )
    : undefined;
  if (support !== undefined) {
    lines.push(`    and ${support}`);
  }
  if (table.expiresAt !== undefined) {
    const expires = memberColumn(table.expiresAt);
    lines.push(`    and (${expires} is null or ${expires} > now())`);
  }
  lines.push(
    ...activeMembershipSql(ctx, disabledColumn(table), undefined).map(
      (part) => `    and ${part}`,
    ),
    ...userActive(ctx, "    ", user),
    ...instancesActive(
      ctx,
      scope,
      (name) => {
        const held = scopeColumn(table, ctx.scopes, name);
        return held === undefined ? undefined : memberColumn(held);
      },
      "    ",
    ),
  );
  return sqlBody(lines.join("\n"));
}

function membershipClaim(ctx: RlsSqlContext): string {
  const raw = subjectClaimJsonSql(ctx, "memberships");
  return ctx.dialect === "supabase"
    ? `coalesce(${raw}, (select auth.jwt()) -> 'app_metadata' -> 'memberships')`
    : raw;
}

/**
 * The body of `member_<scope>_ids()`, with the root scope's API-key rows. In
 * `database` mode on Supabase it is memoized per statement like
 * `permitted_<scope>_ids`, so the policies of one RPC read the memberships
 * once.
 */
export function memberIdsBody(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
): Body {
  const body = memberBody(ctx, scope, type);
  const keys = ctx.apiKeys;
  const keyed =
    keys === undefined || scope !== rootName(ctx)
      ? body
      : {
          sql: `${body.sql}\n  union\n${serviceKeyMemberSql(ctx, keys, scope, type)}`,
          vars: body.vars,
        };
  if (!memoizes(ctx)) {
    return keyed;
  }
  return {
    ...keyed,
    memo: {
      type,
      // Its own slots, so a grant of permitted_<scope>_ids never evicts it.
      scope: `member.${scope}`,
      user: memoUserSql(ctx, subjectIdSql(ctx)),
      key: MEMBER_MEMO_KEY,
      ...(ctx.memo === undefined ? {} : { api: ctx.memo }),
      ...(ctx.memoSpan === undefined ? {} : { span: ctx.memoSpan }),
    },
  };
}

export function memberFunction(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
  anonExecute: boolean,
): string {
  const fn = qualified(ctx, memberIdsHelper(scope));
  const keyed = memberIdsBody(ctx, scope, type);
  const grants = anonExecute
    ? `revoke execute on function ${fn}() from public;
grant execute on function ${fn}() to anon, authenticated;`
    : `revoke execute on function ${fn}() from public, anon;
grant execute on function ${fn}() to authenticated;`;
  return `create or replace function ${fn}()
returns setof ${type}
${functionBody(keyed, keyed.memo === undefined, true)}
${grants}`;
}

/**
 * `member_<scope>_ids(p_roles text[])`: `member_<scope>_ids()` narrowed to
 * memberships holding one of `p_roles` by name, for `rls migrate`'s `role`
 * helpers. Generated only for a scope such a helper names.
 */
export function memberRolesFunction(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
  anonExecute: boolean,
): string {
  const fn = qualified(ctx, memberIdsHelper(scope));
  const body = memberBody(ctx, scope, type, "p_roles");
  const grants = anonExecute
    ? `revoke execute on function ${fn}(text[]) from public;
grant execute on function ${fn}(text[]) to anon, authenticated;`
    : `revoke execute on function ${fn}(text[]) from public, anon;
grant execute on function ${fn}(text[]) to authenticated;`;
  return `create or replace function ${fn}(p_roles text[])
returns setof ${type}
${functionBody(body, true, true)}
${grants}`;
}

/**
 * `member_<scope>_ids_for(p_user uuid)`: `member_<scope>_ids()` for a user the
 * caller names, read from the membership sources (or the mapped table) in
 * either mode, so a token hook can call it before any claim exists. Naming the
 * user is why no client role may execute it. `supabase_auth_admin` may: the
 * hook's claims functions and better-supabase's `memberIdsFor` call it as that
 * role. The grant sits next to the function, so no migration order matters, and
 * runs only where the role exists, so plain Postgres loads the file too. A
 * `team` or `teams` scope takes `p_active text default null` too, the one
 * signature the hook's `team_ids` claim calls with the active tenant; its
 * one-argument form is dropped so a call with the user alone stays
 * unambiguous.
 */
export function memberForFunction(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
): string {
  const fn = qualified(ctx, memberForHelper(scope));
  const body = memberRowsBody(
    ctx,
    scope,
    type,
    "p_user",
    memberForSources(ctx, scope),
  );
  const team = ctx.dialect === "supabase" && isTeamScope(scope);
  const types = team ? "uuid, text" : "uuid";
  return `${team ? `drop function if exists ${fn}(uuid);\n` : ""}create or replace function ${fn}(p_user uuid${team ? ", p_active text default null" : ""})
returns setof ${type}
${functionBody(body, false, false, true)}
revoke execute on function ${fn}(${types}) from public, anon, authenticated;
${authAdminGrants([
  `grant usage on schema ${quoteIdent(helperSchema(ctx))} to supabase_auth_admin;`,
  `grant execute on function ${fn}(${types}) to supabase_auth_admin;`,
])}`;
}

const AUTH_ADMIN_GUARD = `do $permdock$ begin
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'supabase_auth_admin') then
`;
const AUTH_ADMIN_END = `  end if;
end
$permdock$;`;

/** Grants to `supabase_auth_admin` that run only on a database with the role. */
function authAdminGrants(grants: readonly string[]): string {
  return `${AUTH_ADMIN_GUARD}${grants.map((grant) => `    ${grant}\n`).join("")}${AUTH_ADMIN_END}`;
}

/**
 * The `authAdminGrants` blocks of `sql` as plain grants, for a split helpers
 * file: a declarative schema keeps no `do` block, and Supabase always has the
 * role. pg-topo sorts the guarded `do` block before the function it grants on
 * (supabase/pg-toolbelt#658); keep this while that is open.
 */
export function unguardAuthAdminGrants(sql: string): string {
  let out = "";
  let from = 0;
  for (;;) {
    const start = sql.indexOf(AUTH_ADMIN_GUARD, from);
    if (start === -1) {
      return out + sql.slice(from);
    }
    const end = sql.indexOf(AUTH_ADMIN_END, start);
    const body = sql.slice(start + AUTH_ADMIN_GUARD.length, end);
    out += sql.slice(from, start);
    out += body.replaceAll(/^ {4}/gmu, "").trimEnd();
    from = end + AUTH_ADMIN_END.length;
  }
}

const AUTH_ADMIN_GRANT = /^grant [^;]+ to supabase_auth_admin;$/u;

/**
 * `sql` with its plain grants to `supabase_auth_admin` moved into one
 * `authAdminGrants` block at the end, for a `--grants-out` file: a migration
 * may keep a `do` block, and plain Postgres has no such role.
 */
export function guardAuthAdminGrants(sql: string): string {
  const lines = sql.split("\n");
  const grants = lines.filter((line) => AUTH_ADMIN_GRANT.test(line));
  if (grants.length === 0) {
    return sql;
  }
  const rest = lines.filter((line) => !AUTH_ADMIN_GRANT.test(line)).join("\n");
  const trailing = /\s*$/u.exec(rest)?.[0] ?? "";
  return `${rest.trimEnd()}\n${authAdminGrants(grants)}${trailing}`;
}

/**
 * `member_<scope>_ids_of(p_user uuid)`: `member_<scope>_ids_for(p_user)` for
 * the caller only. Any other `p_user` returns no rows, so a client role may
 * execute it without learning another user's memberships.
 */
export function memberOfFunction(
  ctx: RlsSqlContext,
  scope: string,
  type: string,
): string {
  const fn = qualified(ctx, memberOfHelper(scope));
  return `create or replace function ${fn}(p_user uuid)
returns setof ${type}
${functionBody(
  sqlBody(`  select m.id
  from ${qualified(ctx, memberForHelper(scope))}(p_user) as m(id)
  where p_user = ${subjectIdSql(ctx)}`),
  false,
  false,
  true,
)}
revoke execute on function ${fn}(uuid) from public, anon;
grant execute on function ${fn}(uuid) to authenticated;`;
}
