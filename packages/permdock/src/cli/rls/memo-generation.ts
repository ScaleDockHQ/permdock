import type { RlsSqlContext } from "../sql/context.ts";
import type { RlsActiveRow } from "../types.ts";

import { qualifySqlTable } from "../../core/sql.ts";
import { userTypeOf } from "../sql/columns.ts";
import {
  helperSchema,
  qualified,
  quoteIdent,
  quoteTable,
} from "../sql/quote.ts";
import { CUSTOM_ROLES } from "../sql/shared.ts";
import { subjectIdSql } from "../sql/subject.ts";
import { memoWriteSql, memoizes } from "./helper-bodies.ts";

const BUMP = "permdock_bump_memo_generation";

/** `permdock_authz_version_current()`: the caller's stored version. */
export const MEMO_VERSION = "permdock_authz_version_current";
const TRIGGER = "permdock_memo_generation";

type Target = {
  readonly table: string;
  readonly columns: Set<string> | undefined;
};

function add(
  targets: Map<string, Target>,
  table: string,
  columns: readonly string[] = [],
): void {
  const key = qualifySqlTable(table);
  const existing = targets.get(key);
  if (existing === undefined) {
    targets.set(key, {
      table,
      columns: columns.length === 0 ? undefined : new Set(columns),
    });
    return;
  }
  if (existing.columns === undefined || columns.length === 0) {
    targets.set(key, { table: existing.table, columns: undefined });
    return;
  }
  for (const column of columns) {
    existing.columns.add(column);
  }
}

function suspensionTargets(
  targets: Map<string, Target>,
  row: RlsActiveRow | undefined,
): void {
  if (row === undefined) {
    return;
  }
  const columns = [
    ...(row.disabledAt === undefined ? [] : [row.disabledAt]),
    ...(row.status === undefined ? [] : [row.status]),
  ];
  add(targets, row.table, columns);
}

const IDENT = String.raw`(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`;
const READ = new RegExp(
  String.raw`(?<!\bdistinct\s+)(?<!\bextract\s*\([^()]*)\b(?:from|join)\s+(${IDENT})\.(${IDENT})(?![\w$]|\s*[.(])`,
  "gu",
);
const SYSTEM = new Set(["auth", "pg_catalog", "information_schema"]);

function unquote(name: string): string {
  return name.startsWith('"') ? name.slice(1, -1).replaceAll('""', '"') : name;
}

export function readTables(sql: string): readonly string[] {
  const out = new Set<string>();
  for (const [, schema = "", table = ""] of sql.matchAll(READ)) {
    const name = unquote(schema);
    if (!SYSTEM.has(name)) {
      out.add(`${name}.${unquote(table)}`);
    }
  }
  return [...out];
}

/** A `role_permissions` view cannot carry a trigger. */
function memoTable(ctx: RlsSqlContext, table: string): boolean {
  return !(
    ctx.seeds === "view" &&
    qualifySqlTable(table) === `${helperSchema(ctx)}.role_permissions`
  );
}

function memoTargets(
  ctx: RlsSqlContext,
  reads: string,
): ReadonlyMap<string, Target> {
  const schema = helperSchema(ctx);
  const targets = new Map<string, Target>();
  if (memoTable(ctx, `${schema}.role_permissions`)) {
    add(targets, `${schema}.role_permissions`);
  }
  if (ctx.customRoles !== undefined) {
    add(targets, `${schema}.${CUSTOM_ROLES.permissions}`);
    add(targets, `${schema}.${CUSTOM_ROLES.includes}`);
    const roles = ctx.customRoles.table;
    if (roles !== undefined) {
      add(targets, roles.table, [
        roles.key,
        ...(roles.tenant === undefined ? [] : [roles.tenant]),
        ...(roles.scope === undefined ? [] : [roles.scope]),
      ]);
    }
  }
  suspensionTargets(targets, ctx.suspension?.users);
  for (const row of Object.values(ctx.suspension?.scopes ?? {})) {
    suspensionTargets(targets, row);
  }
  for (const entry of ctx.manages ?? []) {
    add(targets, entry.table, [entry.column]);
  }
  if (ctx.supportSessions?.mode === "table") {
    add(targets, ctx.supportSessions.table, [
      ctx.supportSessions.endedAt,
      ctx.supportSessions.expiresAt,
    ]);
  }
  for (const table of readTables(reads)) {
    if (memoTable(ctx, table) && !targets.has(qualifySqlTable(table))) {
      add(targets, table);
    }
  }
  if (ctx.seeds === "view") {
    targets.delete(qualifySqlTable(`${schema}.role_permissions`));
  }
  return targets;
}

function triggersSql(ctx: RlsSqlContext, targets: Iterable<Target>): string {
  const trigger = qualified(ctx, TRIGGER);
  return [...targets]
    .map(({ table, columns }) => {
      const target = quoteTable(qualifySqlTable(table));
      const update =
        columns === undefined
          ? "update"
          : `update of ${[...columns].map((column) => quoteIdent(column)).join(", ")}`;
      return `drop trigger if exists ${quoteIdent(TRIGGER)} on ${target};
create trigger ${quoteIdent(TRIGGER)}
  after insert or ${update} or delete on ${target}
  for each statement execute function ${trigger}();
drop trigger if exists ${quoteIdent(`${TRIGGER}_truncate`)} on ${target};
create trigger ${quoteIdent(`${TRIGGER}_truncate`)}
  after truncate on ${target}
  for each statement execute function ${trigger}();`;
    })
    .join("\n");
}

/**
 * The triggers that invalidate the memo when a write changes permitted ids
 * inside the statement: the permission map, a custom role's grants, a suspended
 * user or scope, and every table `reads` (the memoized helper bodies) selects
 * from, such as the membership sources and the global roles. The hook's version
 * triggers call the same bump.
 */
export function memoGenerationSql(ctx: RlsSqlContext, reads = ""): string {
  if (!memoizes(ctx)) {
    return "";
  }
  const bump = qualified(ctx, BUMP);
  const trigger = qualified(ctx, TRIGGER);
  const put = qualified(ctx, "permdock_memo_put");
  return `-- a permission, custom-role, suspension or membership write changes permitted ids inside the statement
create or replace function ${put}(p_key text, p_value text)
returns void
language sql
volatile
security definer
set search_path = ''
as $$
  select ${memoWriteSql(ctx.memo, "p_key", "p_value")}
$$;
revoke execute on function ${put}(text, text) from public, anon, authenticated;

create or replace function ${bump}()
returns void
language sql
volatile
security definer
set search_path = ''
as $$
  select set_config(
    'permdock.m.gen',
    (coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0')::int + 1)::text,
    true
  )
$$;
revoke execute on function ${bump}() from public, anon, authenticated;

create or replace function ${trigger}()
returns trigger
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  perform ${bump}();
  return null;
end;
$$;
revoke execute on function ${trigger}() from public, anon, authenticated;
${memoVersionSql(ctx)}${triggersSql(ctx, memoTargets(ctx, reads).values())}`;
}

/**
 * The caller's own stored authorization version, which a per-transaction memo
 * key reads so a membership change another session commits is seen at the next
 * statement. PL/pgSQL, so the hook's table may be created after it. It answers
 * only for the signed-in user, so `authenticated` may execute it.
 */
function memoVersionSql(ctx: RlsSqlContext): string {
  const table = ctx.memoSpan?.versionTable;
  if (table === undefined) {
    return "";
  }
  const fn = qualified(ctx, MEMO_VERSION);
  const userExpr =
    ctx.dialect === "supabase"
      ? "case when v_claims = '' then null::uuid else nullif(v_claims::jsonb ->> 'sub', '')::uuid end"
      : subjectIdSql(ctx);
  return `-- the caller's stored authorization version, part of the per-transaction memo key
create or replace function ${fn}()
returns bigint
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_claims text := coalesce(current_setting('request.jwt.claims', true), '');
  v_disc text := md5(concat_ws('|',
    v_claims,
    coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0'),
    statement_timestamp()::text
  ));
  v_memo text := nullif(current_setting('permdock.m.ver', true), '');
  v_user ${userTypeOf(ctx)};
  v_ver bigint;
begin
  if v_memo is not null and left(v_memo, 33) = v_disc || E'\\n' then
    return nullif(substr(v_memo, 34), '')::bigint;
  end if;
  v_user := ${userExpr};
  if v_user is not null then
    select v.version into v_ver from ${table} v where v.user_id = v_user;
  end if;
  perform set_config('permdock.m.ver', v_disc || E'\\n' || coalesce(v_ver::text, ''), true);
  return v_ver;
end;
$$;
revoke execute on function ${fn}() from public, anon;
grant execute on function ${fn}() to authenticated;
`;
}

export function memoReadTriggersSql(
  ctx: RlsSqlContext,
  reads: string,
  covered: string,
): string {
  const done = memoTargets(ctx, covered);
  const targets = new Map<string, Target>();
  for (const table of readTables(reads)) {
    if (memoTable(ctx, table) && !done.has(qualifySqlTable(table))) {
      add(targets, table);
    }
  }
  return targets.size === 0 ? "" : triggersSql(ctx, targets.values());
}
