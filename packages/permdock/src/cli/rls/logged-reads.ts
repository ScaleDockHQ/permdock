import type { Policy, ResourceNode } from "../../index.ts";
import type { RlsSqlContext } from "../sql/context.ts";
import type { RlsReadAudit } from "../types.ts";
import type { BreakGlassEntry } from "./break-glass.ts";

import { scopeField } from "../../core/tenancy.ts";
import { configError } from "../core/errors.ts";
import { idTypeOf } from "../sql/columns.ts";
import { commandFor, tableFor } from "../sql/compile.ts";
import { collectGrants } from "../sql/grants.ts";
import { loggedReadFunction } from "../sql/names.ts";
import {
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import {
  liveSessionPolicySql,
  subjectClaimJsonSql,
  subjectClaimSql,
  subjectIdSql,
} from "../sql/subject.ts";
import { rowsFilter, validSessionSql } from "./break-glass.ts";
import {
  PERMISSION_HELPERS,
  checkName,
  permittedByPermissionHelper,
} from "./permission-keys.ts";
import { rowsHelper } from "./rows.ts";

/**
 * The table every logged read writes one row per record to. Part of the SQL
 * contract.
 */
const READ_AUDIT = "permdock_read_audit";

/** The job function that drops audit rows older than `rls.readAudit.retain`. */
const READ_AUDIT_PRUNE = "permdock_read_audit_prune";

const KEY = /^[A-Za-z][\w.:-]*$/u;
const INTERVAL = /^\d+ (?:minute|hour|day|month|year)s?$/u;

/** One resource that logs reads: what its read function needs. */
export type LoggedReadEntry = {
  readonly resource: string;
  readonly table: string;
  readonly id: string;
  readonly idType: string;
  /** The row's column for the policy's first scope, when the policy has one. */
  readonly tenant: string | undefined;
  readonly purposes: readonly string[];
  /**
   * Per read permission whose every allow lists purposes: those purposes. A
   * permission with a purpose-free allow takes every declared purpose and is
   * absent here.
   */
  readonly bound: ReadonlyMap<string, readonly string[]>;
  /** The break-glass grants on the resource, read through the same function. */
  readonly breakGlass: BreakGlassEntry | undefined;
};

function boundPurposes(
  policy: Policy,
  node: ResourceNode,
  ctx: Pick<RlsSqlContext, "actions">,
): ReadonlyMap<string, readonly string[]> {
  const byPermission = new Map<string, (readonly string[] | undefined)[]>();
  for (const { grant } of collectGrants(policy, { assurance: true })) {
    if (
      grant.permission.resource !== node.name ||
      grant.effect !== "allow" ||
      grant.breakGlass !== undefined ||
      commandFor(grant.permission.action, ctx.actions) !== "select"
    ) {
      continue;
    }
    const list = byPermission.get(grant.permission.key) ?? [];
    list.push(grant.purpose);
    byPermission.set(grant.permission.key, list);
  }
  const out = new Map<string, readonly string[]>();
  for (const [key, lists] of byPermission) {
    if (lists.some((list) => list === undefined)) {
      continue;
    }
    out.set(key, [...new Set(lists.flatMap((list) => list ?? []))].toSorted());
  }
  return out;
}

/** Every resource that declares `audit: { reads: 'logged' }`, in name order. */
export function loggedReadEntries(
  policy: Policy,
  ctx: RlsSqlContext,
  tables: Readonly<Record<string, string>> | undefined,
  breakGlass: readonly BreakGlassEntry[],
): readonly LoggedReadEntry[] {
  const root = policy.scopes[0];
  return [...policy.resources.values()]
    .filter((node) => node.audit !== undefined)
    .toSorted((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((node) => {
      loggedReadFunction(node.name);
      return {
        resource: node.name,
        table: tableFor(node.name, tables),
        id: node.id,
        idType: idTypeOf(ctx, node.name),
        tenant:
          root === undefined
            ? undefined
            : scopeField(node, root.name, policy.scopes),
        purposes: node.audit?.purposes ?? [],
        bound: boundPurposes(policy, node, ctx),
        breakGlass: breakGlass.find((entry) => entry.resource === node.name),
      };
    });
}

/** `rls.readAudit`, checked. */
export function readAuditOptions(given: unknown): RlsReadAudit {
  if (given === undefined) {
    return {};
  }
  if (given === null || typeof given !== "object" || Array.isArray(given)) {
    throw configError(
      "PermDock CLI: rls.readAudit must be { review?: '<permission key>', retain?: '<n> days' }",
    );
  }
  const options: Record<string, unknown> = { ...given };
  for (const key of Object.keys(options)) {
    if (key !== "review" && key !== "retain") {
      throw configError(
        `PermDock CLI: rls.readAudit.${key} is not an option; the options are review and retain`,
      );
    }
  }
  const { review, retain } = options;
  if (
    review !== undefined &&
    (typeof review !== "string" || !KEY.test(review))
  ) {
    throw configError(
      "PermDock CLI: rls.readAudit.review must be a permission key, the permission whose holders read a tenant's read audit",
    );
  }
  if (
    retain !== undefined &&
    (typeof retain !== "string" || !INTERVAL.test(retain))
  ) {
    throw configError(
      "PermDock CLI: rls.readAudit.retain must be an interval such as '400 days', '18 months' or '7 years'",
    );
  }
  return {
    ...(review === undefined ? {} : { review }),
    ...(retain === undefined ? {} : { retain }),
  };
}

/**
 * Who reads the audit: in each tenant, holders of `review` read that tenant's
 * rows; without a scope, holders of `review` read every row. Without `review`
 * no client role reads it.
 */
function reviewSql(
  ctx: RlsSqlContext,
  review: string | undefined,
): string | undefined {
  if (review === undefined) {
    return undefined;
  }
  const root = ctx.scopes[0]?.name;
  if (root === undefined) {
    return `(select ${qualified(ctx, PERMISSION_HELPERS.has)}(${quoteLiteral(review)}))`;
  }
  return `tenant is not null and exists (
      select 1
      from ${qualified(ctx, checkName(permittedByPermissionHelper(root)))}(${quoteLiteral(review)}) i(id)
      where i.id::text = tenant
    )`;
}

function auditTableSql(ctx: RlsSqlContext, options: RlsReadAudit): string {
  const audit = qualified(ctx, quoteIdent(READ_AUDIT));
  const guard = qualified(ctx, "permdock_read_audit_guard");
  const review = reviewSql(ctx, options.review);
  const prune =
    options.retain === undefined
      ? ""
      : `

-- read audit: drops rows older than rls.readAudit.retain; only the owner executes it, so schedule it with pg_cron
create or replace function ${qualified(ctx, READ_AUDIT_PRUNE)}()
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  dropped bigint;
begin
  perform set_config('permdock.read_audit_prune', 'on', true);
  delete from ${audit} where at < now() - interval ${quoteLiteral(options.retain)};
  get diagnostics dropped = row_count;
  perform set_config('permdock.read_audit_prune', '', true);
  return dropped;
end;
$$;
revoke execute on function ${qualified(ctx, READ_AUDIT_PRUNE)}() from public, anon, authenticated;`;
  return `-- read audit: one row per record a logged read returned
create table if not exists ${audit} (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  subject text,
  actor text,
  tenant text,
  resource text not null,
  record_id text not null,
  permission text not null,
  purpose text not null,
  break_glass boolean not null default false
);
create index if not exists ${quoteIdent(`${READ_AUDIT}_tenant_at`)} on ${audit} (tenant, at);
create index if not exists ${quoteIdent(`${READ_AUDIT}_record`)} on ${audit} (resource, record_id, at);
alter table ${audit} enable row level security;
revoke all on table ${audit} from anon, authenticated, public;
${
  review === undefined
    ? `-- no rls.readAudit.review: no client role reads the audit`
    : `grant select on table ${audit} to authenticated;
drop policy if exists ${quoteIdent(`${READ_AUDIT}_review`)} on ${audit};
create policy ${quoteIdent(`${READ_AUDIT}_review`)} on ${audit}
  for select to authenticated
  using (${review});${liveSessionPolicySql(ctx, audit, READ_AUDIT)}`
}

-- read audit: rows are never changed, and deleted only by the retention job
create or replace function ${guard}()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_op = 'DELETE' and current_setting('permdock.read_audit_prune', true) = 'on' then
    return old;
  end if;
  raise exception 'PermDock: % on ${READ_AUDIT} is refused; the read audit is append-only', tg_op
    using errcode = '42501';
end;
$$;
revoke execute on function ${guard}() from public, anon, authenticated;
drop trigger if exists ${quoteIdent(`${READ_AUDIT}_append_only`)} on ${audit};
create trigger ${quoteIdent(`${READ_AUDIT}_append_only`)}
  before update or delete on ${audit}
  for each row execute function ${guard}();
drop trigger if exists ${quoteIdent(`${READ_AUDIT}_no_truncate`)} on ${audit};
create trigger ${quoteIdent(`${READ_AUDIT}_no_truncate`)}
  before truncate on ${audit}
  for each statement execute function ${guard}();${prune}`;
}

/**
 * Refuses a purpose that the resource does not declare, or that no allow of
 * `p_permission` lists. A break-glass read skips both: its purpose comes from
 * the signed claim.
 */
function purposeChecks(entry: LoggedReadEntry): string {
  const declared = `array[${entry.purposes.map(quoteLiteral).join(", ")}]::text[]`;
  const bound = [...entry.bound].toSorted(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  const listed =
    bound.length === 0
      ? ""
      : `
  if not v_break_glass and not (case p_permission
${bound
  .map(
    ([key, purposes]) =>
      `      when ${quoteLiteral(key)} then v_purpose = any(array[${purposes.map(quoteLiteral).join(", ")}]::text[])`,
  )
  .join("\n")}
      else true
    end)
  then
    raise exception 'PermDock: no grant of % lists the purpose %', p_permission, v_purpose
      using errcode = '42501', hint = 'purpose';
  end if;`;
  return `  if v_purpose is null or v_purpose = '' then
    raise exception 'PermDock: a read of ${entry.resource} names its purpose'
      using errcode = '42501', hint = 'purpose';
  end if;
  if not v_break_glass and not (v_purpose = any(${declared})) then
    raise exception 'PermDock: % is not a purpose ${entry.resource} declares', v_purpose
      using errcode = '42501', hint = 'purpose';
  end if;${listed}`;
}

function breakGlassSessionSql(
  ctx: RlsSqlContext,
  entry: LoggedReadEntry,
): string {
  if (entry.breakGlass === undefined) {
    return "";
  }
  return `
  v_session := ${subjectClaimJsonSql(ctx, "break_glass")};
  if ${validSessionSql("v_session", "p_permission")}
  then
    v_break_glass := true;
    if nullif(v_session ->> 'purpose', '') is not null then
      if p_purpose is not null and p_purpose <> v_session ->> 'purpose' then
        raise exception 'PermDock: the break-glass session is for purpose %, not %', v_session ->> 'purpose', p_purpose
          using errcode = '42501', hint = 'purpose';
      end if;
      v_purpose := v_session ->> 'purpose';
    end if;
  end if;`;
}

function actorSql(ctx: RlsSqlContext): string {
  return `coalesce(nullif(${subjectClaimJsonSql(ctx, "act")} ->> 'sub', ''), nullif(${subjectClaimSql(ctx, "client_id")}, ''))`;
}

/**
 * `permdock_read_<resource>(p_permission, p_ids, p_purpose)`: the only read
 * path of a resource that logs reads.
 */
function readFunctionSql(ctx: RlsSqlContext, entry: LoggedReadEntry): string {
  const fn = qualified(ctx, loggedReadFunction(entry.resource));
  const table = quoteQualified(entry.table);
  const audit = qualified(ctx, quoteIdent(READ_AUDIT));
  const rows = qualified(ctx, rowsHelper(entry.resource));
  const id = quoteIdent(entry.id);
  const breakGlass =
    entry.breakGlass === undefined
      ? ""
      : `
      or (v_break_glass and (${rowsFilter(ctx, entry.breakGlass)}))`;
  const tenant =
    entry.tenant === undefined
      ? "null::text"
      : `(p.${quoteIdent(entry.tenant)})::text`;
  return `-- ${entry.resource}: logged reads; RLS writes no select policy and no client role may select, so this function is the read path and logs one row per record
alter table ${table} enable row level security;
revoke select on table ${table} from anon, authenticated;
create or replace function ${fn}(p_permission text, p_ids ${entry.idType}[], p_purpose text)
returns setof ${table}
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_purpose text := p_purpose;
  v_break_glass boolean := false;
  v_session jsonb;
begin${breakGlassSessionSql(ctx, entry)}
${purposeChecks(entry)}
  perform set_config('permdock.purpose', v_purpose, true);
  return query
  with picked as (
    select t.*
    from ${table} t
    where (t.${id} = any(array(select r from ${rows}(p_permission) r))${breakGlass})
      and (p_ids is null or t.${id} = any(p_ids))
  ),
  logged as (
    insert into ${audit} (subject, actor, tenant, resource, record_id, permission, purpose, break_glass)
    select nullif((${subjectIdSql(ctx)})::text, ''), ${actorSql(ctx)}, ${tenant}, ${quoteLiteral(entry.resource)}, (p.${id})::text, p_permission, v_purpose, v_break_glass
    from picked p
    returning 1
  )
  select p.* from picked p;
  perform set_config('permdock.purpose', '', true);
end;
$$;
revoke execute on function ${fn}(text, ${entry.idType}[], text) from public, anon;
grant execute on function ${fn}(text, ${entry.idType}[], text) to authenticated;`;
}

/**
 * The logged read path: the `permdock_read_audit` table, append-only, read by
 * holders of `rls.readAudit.review` in their tenant, pruned by
 * `permdock_read_audit_prune()` under `rls.readAudit.retain`, and one
 * `permdock_read_<resource>` per resource that logs reads. Empty when no
 * resource does.
 */
export function loggedReadsSql(
  ctx: RlsSqlContext,
  entries: readonly LoggedReadEntry[],
  options: RlsReadAudit,
): string {
  if (entries.length === 0) {
    return "";
  }
  return [
    auditTableSql(ctx, options),
    ...entries.map((entry) => readFunctionSql(ctx, entry)),
  ].join("\n\n");
}
