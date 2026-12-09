import type { RoleKeys } from "../../supabase/roles.ts";
import type { PermDockConfig } from "../types.ts";
import type { Parts } from "./parts.ts";

import { AUTHZ_EVENT } from "../../supabase/authz-topic.ts";
import { AUTHZ_VERSION_TABLE } from "../../supabase/sources.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { quoteIdent, quoteLiteral, quoteQualified } from "../sql/quote.ts";

const VERSION_TRIGGER = "permdock_authz_version";

/**
 * Insert, update and delete statement triggers with transition tables, running
 * `call`.
 */
function statementTriggers(target: string, call: string): string {
  return `drop trigger if exists ${quoteIdent(STATEMENT_TRIGGERS.insert)} on ${target};
create trigger ${quoteIdent(STATEMENT_TRIGGERS.insert)}
  after insert on ${target}
  referencing new table as permdock_new
  for each statement execute function ${call};
drop trigger if exists ${quoteIdent(STATEMENT_TRIGGERS.update)} on ${target};
create trigger ${quoteIdent(STATEMENT_TRIGGERS.update)}
  after update on ${target}
  referencing old table as permdock_old new table as permdock_new
  for each statement execute function ${call};
drop trigger if exists ${quoteIdent(STATEMENT_TRIGGERS.delete)} on ${target};
create trigger ${quoteIdent(STATEMENT_TRIGGERS.delete)}
  after delete on ${target}
  referencing old table as permdock_old
  for each statement execute function ${call};`;
}
/** The statement triggers on a direct membership table, one per event. */
const STATEMENT_TRIGGERS = {
  insert: "permdock_authz_version_insert",
  update: "permdock_authz_version_update",
  delete: "permdock_authz_version_delete",
} as const;

export const AUTHZ_VERSION_BUMP = "permdock_bump_authz_version_for";

export function versionSql(parts: Parts): string {
  if (!parts.version) {
    return "";
  }
  const schema = quoteIdent(parts.schema);
  const versionTable = `${schema}.${quoteIdent(AUTHZ_VERSION_TABLE)}`;
  const bump = `${schema}.permdock_bump_authz_version`;
  const bumpFor = `${schema}.${AUTHZ_VERSION_BUMP}`;
  const tables = [
    ...new Map(
      parts.sources
        .filter((source) => source.sql.userThrough === undefined)
        .map((source) => [source.sql.table, source.sql.user]),
    ),
  ];
  if (parts.roles !== undefined) {
    tables.push([parts.roles.table, parts.roles.user]);
  }
  if (parts.hook.teams !== undefined) {
    tables.push([parts.hook.teams.table, parts.hook.teams.user]);
  }
  // A user who becomes or stops being a contact gets a new principal_kind claim.
  if (
    parts.contacts !== undefined &&
    !tables.some(([name]) => name === parts.contacts?.table)
  ) {
    tables.push([parts.contacts.table, parts.contacts.user]);
  }
  const triggers = tables
    .map(([name, user]) => {
      const target = quoteQualified(name);
      const argument = quoteLiteral(user);
      return `drop trigger if exists ${quoteIdent(VERSION_TRIGGER)} on ${target};
drop trigger if exists ${quoteIdent(STATEMENT_TRIGGERS.insert)} on ${target};
create trigger ${quoteIdent(STATEMENT_TRIGGERS.insert)}
  after insert on ${target}
  referencing new table as permdock_new
  for each statement execute function ${bump}(${argument});
drop trigger if exists ${quoteIdent(STATEMENT_TRIGGERS.update)} on ${target};
create trigger ${quoteIdent(STATEMENT_TRIGGERS.update)}
  after update on ${target}
  referencing old table as permdock_old new table as permdock_new
  for each statement execute function ${bump}(${argument});
drop trigger if exists ${quoteIdent(STATEMENT_TRIGGERS.delete)} on ${target};
create trigger ${quoteIdent(STATEMENT_TRIGGERS.delete)}
  after delete on ${target}
  referencing old table as permdock_old
  for each statement execute function ${bump}(${argument});`;
    })
    .join("\n");
  return `-- the authorization version: bumped on every membership change, written to authz_ver
create table if not exists ${versionTable} (
  user_id uuid primary key references auth.users on delete cascade,
  version bigint not null default 0
);
alter table ${versionTable} enable row level security;
revoke all on table ${versionTable} from anon, authenticated, public;

-- bumps each listed user once, skipping users already deleted from auth.users; no client role may call it
create or replace function ${bumpFor}(p_users uuid[])
returns void
language sql
security definer
set search_path = ''
as $$
  insert into ${versionTable} as v (user_id, version)
  select distinct u, 1 from unnest(p_users) u
  where u is not null and exists (select 1 from auth.users au where au.id = u)
  on conflict (user_id) do update set version = v.version + 1;
  select set_config(
    'permdock.m.gen',
    (coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0')::int + 1)::text,
    true
  )
$$;
revoke execute on function ${bumpFor}(uuid[]) from public, anon, authenticated;

-- one bump per statement: the users in the transition tables, old and new, each once
create or replace function ${bump}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  column_name text := tg_argv[0];
  users uuid[] := '{}';
  holder uuid[];
begin
  if tg_op <> 'INSERT' then
    execute format('select coalesce(array_agg(distinct %1$I::text::uuid), ''{}'') from permdock_old where %1$I is not null', column_name)
      into holder;
    users := users || holder;
  end if;
  if tg_op <> 'DELETE' then
    execute format('select coalesce(array_agg(distinct %1$I::text::uuid), ''{}'') from permdock_new where %1$I is not null', column_name)
      into holder;
    users := users || holder;
  end if;
  perform ${bumpFor}(users);
  return null;
end;
$$;
revoke execute on function ${bump}() from public, anon, authenticated;
${triggers}${broadcastSql(parts, versionTable)}${memberUsersVersionSql(parts, bumpFor)}${managedVersionSql(parts, bumpFor)}${plansVersionSql(parts, bumpFor)}${roleKeysVersionSql(parts, versionTable)}`;
}

const AUTHZ_RECEIVE_POLICY = `create policy permdock_authz_version_receive on realtime.messages
      for select to authenticated
      using (
        realtime.messages.extension = 'broadcast'
        and (select realtime.topic()) = 'authz:' || (select auth.uid())::text
      );`;

/** The receive policy as a `do` block, for a migration that may lack the table. */
function authzReceiveEmbed(): string {
  return `

-- each user receives their own authz:<uid> topic, and no user may join the server topic
do $$
begin
  if to_regclass('realtime.messages') is not null and not exists (
    select 1 from pg_policies
    where schemaname = 'realtime' and tablename = 'messages'
      and policyname = 'permdock_authz_version_receive'
  ) then
    ${AUTHZ_RECEIVE_POLICY}
  end if;
end;
$$;`;
}

const AUTHZ_RECEIVE_FILE = `-- Each user receives their own authz:<uid> topic, and no user may join the server topic.
-- This policy sits outside the scoped declarative sync: pg-delta's shadow database has no realtime.messages.
-- Apply this file with an unscoped sync only where the Realtime service has created the table.
create policy permdock_authz_version_receive on realtime.messages
  for select to authenticated
  using (
    realtime.messages.extension = 'broadcast'
    and (select realtime.topic()) = 'authz:' || (select auth.uid())::text
  );
`;

/** The receive policy as a plain statement in a declarative schema file. */
const AUTHZ_RECEIVE_DECLARATIVE = `

-- each user receives their own authz:<uid> topic, and no user may join the server topic
-- (supabase.hook.broadcast.receivePolicy 'declarative': the declarative sync must include realtime.messages)
${AUTHZ_RECEIVE_FILE.split("\n").slice(3).join("\n").trimEnd()}`;

/**
 * Moves the receive policy out of a schema file, or with `keep` turns it into a
 * plain `create policy` there. A migration keeps the guarded block.
 */
export function asideAuthzReceive(
  sql: string,
  keep = false,
): { readonly sql: string; readonly receive: string | undefined } {
  const embed = authzReceiveEmbed();
  if (!sql.includes(embed)) {
    return { sql, receive: undefined };
  }
  if (keep) {
    return {
      sql: sql.replace(embed, AUTHZ_RECEIVE_DECLARATIVE),
      receive: undefined,
    };
  }
  return { sql: sql.replace(embed, ""), receive: AUTHZ_RECEIVE_FILE };
}

/** Whether the config keeps the receive policy in the declarative hook file. */
export function keepsAuthzReceive(config: PermDockConfig): boolean {
  const broadcast = config.supabase?.hook?.broadcast;
  return broadcast !== undefined && broadcast !== false
    ? broadcast.receivePolicy === "declarative"
    : false;
}

/**
 * Every version row written is sent as `{ user_id, version }` on the server
 * topic and on the user's `authz:<uid>`, in the shape better-supabase's
 * `subscribeAuthzVersions` and `SessionProvider` read.
 */
function broadcastSql(parts: Parts, versionTable: string): string {
  const broadcast = parts.broadcast;
  if (broadcast === undefined) {
    return "";
  }
  const send = `${quoteIdent(parts.schema)}.permdock_broadcast_authz_version`;
  const payload =
    "jsonb_build_object('user_id', r.user_id, 'version', r.version)";
  const event = quoteLiteral(AUTHZ_EVENT);
  const receive = broadcast.receivePolicy === false ? "" : authzReceiveEmbed();
  return `

-- sends every version bump on the server topic and on the user's authz:<uid>
create or replace function ${send}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  r record;
begin
  if to_regprocedure('realtime.send(jsonb, text, text, boolean)') is not null then
    for r in select * from permdock_new loop
      perform realtime.send(${payload}, ${event}, ${quoteLiteral(broadcast.topic)}, true);
      perform realtime.send(${payload}, ${event}, 'authz:' || r.user_id::text, true);
    end loop;
  end if;
  return null;
end;
$$;
revoke execute on function ${send}() from public, anon, authenticated;
drop trigger if exists permdock_authz_version_broadcast on ${versionTable};
drop trigger if exists permdock_authz_version_broadcast_insert on ${versionTable};
create trigger permdock_authz_version_broadcast_insert
  after insert on ${versionTable}
  referencing new table as permdock_new
  for each statement execute function ${send}();
drop trigger if exists permdock_authz_version_broadcast_update on ${versionTable};
create trigger permdock_authz_version_broadcast_update
  after update on ${versionTable}
  referencing new table as permdock_new
  for each statement execute function ${send}();${receive}`;
}

function signedUp(user: string): string {
  return `exists (select 1 from auth.users a where a.id = ${user})`;
}

/**
 * Every membership source whose user id lives in another table: a row of the
 * source bumps the users its old and new references hold, and a change of that
 * table's user id (a contact re-linked to another login) bumps the old and the
 * new user.
 */
function memberUsersVersionSql(parts: Parts, bumpFor: string): string {
  const holders = new Map<
    string,
    { readonly table: string; readonly users: RoleKeys }
  >();
  for (const source of parts.sources) {
    const users = source.sql.userThrough;
    if (users !== undefined) {
      holders.set(
        JSON.stringify([
          tableKey(source.sql.table),
          tableKey(users.table),
          users.id,
          users.key,
          users.ref,
        ]),
        { table: source.sql.table, users },
      );
    }
  }
  if (holders.size === 0) {
    return "";
  }
  const byTable = new Map<
    string,
    { readonly table: string; readonly users: RoleKeys[] }
  >();
  for (const holder of holders.values()) {
    const key = tableKey(holder.table);
    const group = byTable.get(key);
    if (group === undefined) {
      byTable.set(key, { table: holder.table, users: [holder.users] });
    } else {
      group.users.push(holder.users);
    }
  }
  const memberBump = `${quoteIdent(parts.schema)}.permdock_bump_authz_version_member_users`;
  const linkedBump = `${quoteIdent(parts.schema)}.permdock_bump_authz_version_linked_users`;
  const groups = [...byTable];
  // One statement bumps the users the old and the new rows reference. The two
  // branches are separate statements: a transition table that the trigger event
  // does not have must never be parsed.
  const lookup = (users: RoleKeys, indent: string): string => {
    const bumpFrom = (side: "old" | "new"): string =>
      `${indent}  perform ${bumpFor}(array(
${indent}    select u.${quoteIdent(users.key)}::uuid from ${quoteQualified(users.table)} u
${indent}    where u.${quoteIdent(users.id)} in (select t.${quoteIdent(users.ref)} from permdock_${side} t)
${indent}      and ${signedUp(`u.${quoteIdent(users.key)}::uuid`)}
${indent}  ));`;
    return `${indent}if tg_op <> 'INSERT' then
${bumpFrom("old")}
${indent}end if;
${indent}if tg_op <> 'DELETE' then
${bumpFrom("new")}
${indent}end if;`;
  };
  const body = groups
    .map(([key, group]) => {
      if (groups.length === 1) {
        return group.users.map((users) => lookup(users, "  ")).join("\n");
      }
      const dot = key.indexOf(".");
      return `  if tg_table_schema = ${quoteLiteral(key.slice(0, dot))} and tg_table_name = ${quoteLiteral(key.slice(dot + 1))} then
${group.users.map((users) => lookup(users, "    ")).join("\n")}
  end if;`;
    })
    .join("\n");
  const memberTriggers = groups
    .map(([, group]) => {
      const target = quoteQualified(group.table);
      return `drop trigger if exists ${quoteIdent(VERSION_TRIGGER)} on ${target};
${statementTriggers(target, `${memberBump}()`)}`;
    })
    .join("\n");
  const userTables = new Map<
    string,
    { readonly table: string; readonly key: string; readonly ids: Set<string> }
  >();
  for (const { users } of holders.values()) {
    const key = JSON.stringify([tableKey(users.table), users.key]);
    const entry = userTables.get(key) ?? {
      table: users.table,
      key: users.key,
      ids: new Set<string>(),
    };
    entry.ids.add(users.id);
    userTables.set(key, entry);
  }
  const userTriggers = [...userTables.values()]
    .map((entry) => {
      const target = quoteQualified(entry.table);
      const name = quoteIdent(`${VERSION_TRIGGER}_${entry.key}`);
      const columns = [entry.key, ...entry.ids].map(quoteIdent).join(", ");
      return `drop trigger if exists ${name} on ${target};
create trigger ${name}
  after update of ${columns} or delete on ${target}
  for each row execute function ${linkedBump}(${quoteLiteral(entry.key)});`;
    })
    .join("\n");
  return `

-- a membership whose user id lives in another table bumps the users its old and new rows reference
create or replace function ${memberBump}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
${body}
  return null;
end;
$$;
revoke execute on function ${memberBump}() from public, anon, authenticated;
${memberTriggers}

-- re-linking that table's user id moves every membership that references the row: bump the old and the new user,
-- skipping a login being deleted (its version row goes with it)
create or replace function ${linkedBump}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  column_name text := tg_argv[0];
begin
  perform ${bumpFor}(array(
    select u
    from unnest(array[
      case when tg_op <> 'INSERT' then to_jsonb(old) ->> column_name end,
      case when tg_op <> 'DELETE' then to_jsonb(new) ->> column_name end
    ]::uuid[]) u
    where ${signedUp("u")}
  ));
  return null;
end;
$$;
revoke execute on function ${linkedBump}() from public, anon, authenticated;
${userTriggers}`;
}

type RoleKeyHolder = {
  readonly table: string;
  readonly user: string;
  readonly userThrough?: RoleKeys;
  readonly through: RoleKeys;
};

/**
 * Every table whose role column references a roles table: the global roles and
 * the membership sources.
 */
function roleKeyHolders(parts: Parts): readonly RoleKeyHolder[] {
  const holders: RoleKeyHolder[] = [];
  if (parts.roles?.through !== undefined) {
    holders.push({
      table: parts.roles.table,
      user: parts.roles.user,
      through: parts.roles.through,
    });
  }
  for (const source of parts.sources) {
    for (const through of source.sql.throughs) {
      holders.push({
        table: source.sql.table,
        user: source.sql.user,
        ...(source.sql.userThrough === undefined
          ? {}
          : { userThrough: source.sql.userThrough }),
        through,
      });
    }
  }
  const seen = new Set<string>();
  return holders.filter((holder) => {
    const key = JSON.stringify([
      tableKey(holder.table),
      holder.user,
      holder.userThrough === undefined
        ? null
        : [
            tableKey(holder.userThrough.table),
            holder.userThrough.id,
            holder.userThrough.key,
          ],
      tableKey(holder.through.table),
      holder.through.key,
      holder.through.match,
    ]);
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

/**
 * The holders of the roles rows in `source`, a relation of the roles table's
 * columns (`permdock_old`, `permdock_new` or a difference of the two).
 */
function holderSelect(holder: RoleKeyHolder, source: string): string {
  const held = holder.through.match
    .map(([ref, id]) => `h.${quoteIdent(ref)} = r.${quoteIdent(id)}`)
    .join(" and ");
  return holder.userThrough === undefined
    ? `select h.${quoteIdent(holder.user)}::uuid as user_id from ${quoteQualified(holder.table)} h join ${source} r on ${held}`
    : `select u.${quoteIdent(holder.userThrough.key)}::uuid as user_id from ${quoteQualified(holder.table)} h join ${quoteQualified(holder.userThrough.table)} u on u.${quoteIdent(holder.userThrough.id)} = h.${quoteIdent(holder.user)} join ${source} r on ${held}`;
}

function bumpHolders(
  selects: readonly string[],
  versionTable: string,
  indent: string,
): string {
  return `${indent}insert into ${versionTable} as v (user_id, version)
${indent}select distinct h.user_id, 1
${indent}from (
${indent}  ${selects.join(`\n${indent}  union\n${indent}  `)}
${indent}) h
${indent}where h.user_id is not null
${indent}  and exists (select 1 from auth.users au where au.id = h.user_id)
${indent}on conflict (user_id) do update set version = v.version + 1;`;
}

/**
 * An insert bumps the new holders, a delete the old ones, and an update the
 * holders of every row whose key or ids differ between `permdock_old` and
 * `permdock_new`: a row that kept them is in both and bumps no one, so an edit
 * to another column writes nothing.
 */
function roleKeysBumpSql(
  holders: readonly RoleKeyHolder[],
  versionTable: string,
  indent: string,
): string {
  const columns = [
    ...new Set(
      holders.flatMap((holder) => [
        holder.through.key,
        ...holder.through.match.map(([, id]) => id),
      ]),
    ),
  ]
    .map(quoteIdent)
    .join(", ");
  const changed = (from: string, other: string): string =>
    `(select ${columns} from ${from} except select ${columns} from ${other})`;
  const rows = (source: string): string[] =>
    holders.map((holder) => holderSelect(holder, source));
  return `${indent}if tg_op = 'INSERT' then
${bumpHolders(rows("permdock_new"), versionTable, `${indent}  `)}
${indent}elsif tg_op = 'DELETE' then
${bumpHolders(rows("permdock_old"), versionTable, `${indent}  `)}
${indent}else
${bumpHolders([...rows(changed("permdock_old", "permdock_new")), ...rows(changed("permdock_new", "permdock_old"))], versionTable, `${indent}  `)}
${indent}end if;`;
}

/**
 * `rls.plans` in `jwt` mode: a plan row added, removed, expired by an edit or
 * moved to another tenant changes the `plans` entry of that tenant's root-scope
 * memberships, so one statement trigger bumps `authz_ver` for every member of
 * each tenant the old and new rows name. A token carries the new plans from its
 * next issue, and a `fresh` check sees the bump at once.
 */
function plansVersionSql(parts: Parts, bumpFor: string): string {
  const plans = parts.plans;
  if (plans === undefined) {
    return "";
  }
  // A source holds the root scope as a fixed value or in a scope column.
  const sources = parts.sources.filter(
    (source) =>
      source.sql.userThrough === undefined &&
      (!("value" in source.sql.manifest.scope) ||
        source.sql.manifest.scope.value === parts.root),
  );
  if (sources.length === 0) {
    return "";
  }
  const bump = `${quoteIdent(parts.schema)}.permdock_bump_authz_version_plans`;
  const tenant = quoteIdent(plans.tenant);
  const rootOnly = (source: (typeof sources)[number]): string => {
    const scope = source.sql.manifest.scope;
    return "column" in scope
      ? `m.${quoteIdent(scope.column)} = ${quoteLiteral(parts.root)}\n        and `
      : "";
  };
  const side = (name: "old" | "new"): string => {
    const queries = sources.map(
      (source) =>
        `      select m.${quoteIdent(source.sql.user)}::uuid from ${quoteQualified(source.sql.table)} m
      where m.${quoteIdent(source.sql.manifest.id.column)}::text in (select t.${tenant}::text from permdock_${name} t where t.${tenant} is not null)
        and ${rootOnly(source)}${signedUp(`m.${quoteIdent(source.sql.user)}::uuid`)}`,
    );
    return `    users := users || array(\n${queries.join("\n      union\n")}\n    );`;
  };
  const target = quoteQualified(plans.table);
  return `

-- a tenant's plans are in the plans entry of its members' memberships: a change bumps each member
create or replace function ${bump}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  users uuid[] := '{}';
begin
  if tg_op <> 'INSERT' then
${side("old")}
  end if;
  if tg_op <> 'DELETE' then
${side("new")}
  end if;
  perform ${bumpFor}(users);
  return null;
end;
$$;
revoke execute on function ${bump}() from public, anon, authenticated;
drop trigger if exists ${quoteIdent("permdock_authz_version_plans_insert")} on ${target};
create trigger ${quoteIdent("permdock_authz_version_plans_insert")}
  after insert on ${target}
  referencing new table as permdock_new
  for each statement execute function ${bump}();
drop trigger if exists ${quoteIdent("permdock_authz_version_plans_update")} on ${target};
create trigger ${quoteIdent("permdock_authz_version_plans_update")}
  after update on ${target}
  referencing old table as permdock_old new table as permdock_new
  for each statement execute function ${bump}();
drop trigger if exists ${quoteIdent("permdock_authz_version_plans_delete")} on ${target};
create trigger ${quoteIdent("permdock_authz_version_plans_delete")}
  after delete on ${target}
  referencing old table as permdock_old
  for each statement execute function ${bump}();`;
}

/**
 * When a managed root row's managing-scope column changes (`rls.manages`), bump
 * `authz_ver` for the members of both the old and the new managing-scope
 * instance.
 */
function managedVersionSql(parts: Parts, bumpFor: string): string {
  const manages = parts.manages ?? [];
  if (manages.length === 0) {
    return "";
  }
  const byTable = new Map<
    string,
    {
      readonly table: string;
      readonly lookups: readonly {
        readonly column: string;
        readonly memberTable: string;
        readonly memberUser: string;
        readonly memberScopeCol: string;
      }[];
    }
  >();
  for (const entry of manages) {
    const sources = parts.sources.filter(
      (source) =>
        source.sql.scope === entry.scope &&
        source.sql.userThrough === undefined,
    );
    const lookups = sources.map((source) => ({
      column: entry.column,
      memberTable: source.sql.table,
      memberUser: source.sql.user,
      memberScopeCol: source.sql.manifest.id.column,
    }));
    if (lookups.length === 0) {
      continue;
    }
    const key = tableKey(entry.table);
    const existing = byTable.get(key);
    if (existing === undefined) {
      byTable.set(key, { table: entry.table, lookups });
    } else {
      byTable.set(key, {
        table: existing.table,
        lookups: [...existing.lookups, ...lookups],
      });
    }
  }
  if (byTable.size === 0) {
    return "";
  }
  const bump = `${quoteIdent(parts.schema)}.permdock_bump_authz_version_managed`;
  const lookupBlock = (
    lookups: readonly {
      readonly column: string;
      readonly memberTable: string;
      readonly memberUser: string;
      readonly memberScopeCol: string;
    }[],
    indent: string,
  ): string => {
    const sideSql = (side: "old" | "new"): string => {
      const queries = lookups.map(
        (item) =>
          `${indent}      select m.${quoteIdent(item.memberUser)}::uuid from ${quoteQualified(item.memberTable)} m
${indent}      where m.${quoteIdent(item.memberScopeCol)} in (select t.${quoteIdent(item.column)} from permdock_${side} t where t.${quoteIdent(item.column)} is not null)
${indent}        and ${signedUp(`m.${quoteIdent(item.memberUser)}::uuid`)}`,
      );
      return `${indent}  users := users || array(\n${queries.join(`\n${indent}      union\n`)}\n${indent}  );`;
    };
    return `${indent}if tg_op <> 'INSERT' then
${sideSql("old")}
${indent}end if;
${indent}if tg_op <> 'DELETE' then
${sideSql("new")}
${indent}end if;
${indent}perform ${bumpFor}(users);`;
  };
  const groups = [...byTable];
  const body = groups
    .map(([key, group]) => {
      if (groups.length === 1) {
        return lookupBlock(group.lookups, "  ");
      }
      const dot = key.indexOf(".");
      return `  if tg_table_schema = ${quoteLiteral(key.slice(0, dot))} and tg_table_name = ${quoteLiteral(key.slice(dot + 1))} then
${lookupBlock(group.lookups, "    ")}
  end if;`;
    })
    .join("\n");
  const triggers = groups
    .map(([, group]) => {
      const target = quoteQualified(group.table);
      const insertName = "permdock_authz_version_managed_insert";
      const updateName = "permdock_authz_version_managed_update";
      const deleteName = "permdock_authz_version_managed_delete";
      return `drop trigger if exists ${quoteIdent(insertName)} on ${target};
create trigger ${quoteIdent(insertName)}
  after insert on ${target}
  referencing new table as permdock_new
  for each statement execute function ${bump}();
drop trigger if exists ${quoteIdent(updateName)} on ${target};
create trigger ${quoteIdent(updateName)}
  after update on ${target}
  referencing old table as permdock_old new table as permdock_new
  for each statement execute function ${bump}();
drop trigger if exists ${quoteIdent(deleteName)} on ${target};
create trigger ${quoteIdent(deleteName)}
  after delete on ${target}
  referencing old table as permdock_old
  for each statement execute function ${bump}();`;
    })
    .join("\n");
  return `

-- a managed root row moved between managing instances changes what those members manage
create or replace function ${bump}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  users uuid[] := '{}';
begin
${body}
  return null;
end;
$$;
revoke execute on function ${bump}() from public, anon, authenticated;
${triggers}`;
}

/**
 * A new membership role, a removed one, or a renamed role key changes the
 * `roles` claim, so an insert, update or delete on the roles table bumps each
 * holder. A moved row bumps the old holder and the new one.
 */
function roleKeysVersionSql(parts: Parts, versionTable: string): string {
  const holders = roleKeyHolders(parts);
  if (holders.length === 0) {
    return "";
  }
  const byTable = new Map<
    string,
    { readonly table: string; readonly holders: RoleKeyHolder[] }
  >();
  for (const holder of holders) {
    const key = tableKey(holder.through.table);
    const group = byTable.get(key);
    if (group === undefined) {
      byTable.set(key, { table: holder.through.table, holders: [holder] });
    } else {
      group.holders.push(holder);
    }
  }
  const bump = `${quoteIdent(parts.schema)}.permdock_bump_authz_version_role_keys`;
  const groups = [...byTable];
  const body = groups
    .map(([key, group]) => {
      if (groups.length === 1) {
        return roleKeysBumpSql(group.holders, versionTable, "  ");
      }
      const dot = key.indexOf(".");
      return `  if tg_table_schema = ${quoteLiteral(key.slice(0, dot))} and tg_table_name = ${quoteLiteral(key.slice(dot + 1))} then
${roleKeysBumpSql(group.holders, versionTable, "    ")}
  end if;`;
    })
    .join("\n");
  const triggers = groups
    .map(([, group]) => {
      const target = quoteQualified(group.table);
      return `drop trigger if exists ${quoteIdent(VERSION_TRIGGER)} on ${target};
${statementTriggers(target, `${bump}()`)}`;
    })
    .join("\n");
  return `

-- a renamed role key changes the roles of everyone who holds it, globally or through a membership
create or replace function ${bump}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
${body}
  return null;
end;
$$;
revoke execute on function ${bump}() from public, anon, authenticated;
${triggers}`;
}
