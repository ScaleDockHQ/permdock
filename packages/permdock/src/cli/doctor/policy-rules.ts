import { resolve } from "node:path";

import type { DoctorFiles, DoctorFinding } from "../shared/doctor-types.ts";
import type { SqlNode, SqlPolicy } from "../sql/ast.ts";
import type { TenantPredicate } from "../sql/tenant-predicates.ts";
import type { PermDockConfig } from "../types.ts";

import { isRecord } from "../../core/compact.ts";
import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import { outFiles } from "../core/output-files.ts";
import { rel, sqlFiles } from "../files.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { nodeFiles } from "../shared/doctor-files.ts";
import {
  SqlSyntaxError,
  charIndex,
  parseSqlFile,
  readPolicy,
  readRelation,
} from "../sql/ast.ts";
import { isBetterSupabaseModule } from "../sql/bsb-module.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { group, sqlStatements } from "../sql/statements.ts";
import { tenantPredicates } from "../sql/tenant-predicates.ts";
import { clockFindings, uniqueTargets } from "./clock-columns.ts";
import { permdockSchema } from "./schema-checks.ts";

/** One SQL file the policy rules read. */
export type PolicySource = {
  readonly file: string;
  readonly text: string;
  /** Written by `permdock generate` or a better-supabase block. */
  readonly generated: boolean;
};

/** The codes `policyRuleFindings` reports, in the order of the doctor table. */
export const POLICY_RULE_CODES = [
  "PD146",
  "PD147",
  "PD148",
  "PD149",
  "PD150",
  "PD151",
  "PD152",
  "PD153",
  "PD154",
  "PD160",
] as const;
export type PolicyRuleCode = (typeof POLICY_RULE_CODES)[number];

/** A `create policy` statement with where it sits. */
type FoundPolicy = SqlPolicy & {
  readonly file: string;
  readonly line: number;
  readonly generated: boolean;
  /** `schema.table`, lower case. */
  readonly key: string;
  readonly predicates: readonly TenantPredicate[];
  /** Every relation the clauses read, as `schema.table`. */
  readonly reads: readonly string[];
  /**
   * A later statement of the same stream drops the policy, drops its table or
   * replaces the clause that held the predicates, so the database no longer
   * runs what this statement wrote.
   */
  readonly superseded?: boolean;
};

const NAME = String.raw`((?:"[^"]+"|\w+)(?:\s*\.\s*(?:"[^"]+"|\w+))?)`;
const IDENT = String.raw`("[^"]+"|\w+)`;
const CREATE_INDEX = new RegExp(
  String.raw`^create\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:(?:"[^"]+"|\w+)\s+)?on\s+(?:only\s+)?${NAME}\s*(?:using\s+\w+\s*)?\(\s*("[^"]+"|\w+)`,
  "iu",
);
const CREATE_TABLE = new RegExp(
  String.raw`^create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${NAME}`,
  "iu",
);
const ALTER_TABLE = new RegExp(
  String.raw`^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}`,
  "iu",
);
const KEY_LIST = /\b(?:primary\s+key|unique)\s*\(\s*("[^"]+"|\w+)/giu;
const COLUMN_KEY =
  /(?:^|,|\()\s*("[^"]+"|\w+)\s+[^,()]*?(?:\([^()]*\)[^,()]*?)?\b(?:primary\s+key|unique)\b/giu;
const DROP_POLICY = new RegExp(
  String.raw`^drop\s+policy\s+(?:if\s+exists\s+)?${IDENT}\s+on\s+${NAME}`,
  "iu",
);
const ALTER_POLICY = new RegExp(
  String.raw`^alter\s+policy\s+${IDENT}\s+on\s+${NAME}\s`,
  "iu",
);
const RENAME_POLICY = new RegExp(
  String.raw`^alter\s+policy\s+${IDENT}\s+on\s+${NAME}\s+rename\s+to\s+${IDENT}`,
  "iu",
);
const DROP_TABLE = new RegExp(
  String.raw`^drop\s+table\s+(?:if\s+exists\s+)?${NAME}`,
  "iu",
);

const PRIVILEGES = String.raw`((?:all(?:\s+privileges)?|select|insert|update|delete|truncate|references|trigger)(?:\s*\([^)]*\))?(?:\s*,\s*(?:all(?:\s+privileges)?|select|insert|update|delete|truncate|references|trigger)(?:\s*\([^)]*\))?)*)`;
const GRANT_TABLE = new RegExp(
  String.raw`^grant\s+${PRIVILEGES}\s+on\s+(?:table\s+)?((?!all\s+tables\b)[^;]+?)\s+to\s+([^;]+?)(?:\s+with\s+grant\s+option)?\s*;?\s*$`,
  "iu",
);
const REVOKE_TABLE = new RegExp(
  String.raw`^revoke\s+(?:grant\s+option\s+for\s+)?${PRIVILEGES}\s+on\s+(?:table\s+)?((?!all\s+tables\b)[^;]+?)\s+from\s+([^;]+?)(?:\s+(?:cascade|restrict))?\s*;?\s*$`,
  "iu",
);
const ALL_TABLES = new RegExp(
  String.raw`^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?${PRIVILEGES}\s+on\s+all\s+tables\s+in\s+schema\s+([^;]+?)\s+(?:to|from)\s+([^;]+?)(?:\s+(?:with\s+grant\s+option|cascade|restrict))?\s*;?\s*$`,
  "iu",
);
const DEFAULT_PRIVILEGES = new RegExp(
  String.raw`^alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+[^;]+?\s+)?in\s+schema\s+([^;]+?)\s+(grant|revoke)\s+(?:grant\s+option\s+for\s+)?${PRIVILEGES}\s+on\s+tables\s+(?:to|from)\s+([^;]+?)(?:\s+(?:with\s+grant\s+option|cascade|restrict))?\s*;?\s*$`,
  "iu",
);
/** `grant <role> to <member>`: the member inherits what the role holds. */
const GRANT_ROLE =
  /^grant\s+(?!.*\bon\b)[^;]+?\s+to\s+([^;]+?)(?:\s+with\s+\w+\s+option)?\s*;?\s*$/iu;

/** The roles Supabase's default privileges give every table in `public`. */
const SUPABASE_DEFAULT_ROLES = ["anon", "authenticated", "service_role"];
const TABLE_COMMANDS = ["select", "insert", "update", "delete"] as const;
/** Roles a privilege rule never reports: they bypass RLS or own the tables. */
const UNCHECKED_ROLES = new Set([
  "public",
  "postgres",
  "service_role",
  "supabase_admin",
  "current_user",
  "session_user",
  "current_role",
]);

function privilegeSet(list: string): readonly string[] {
  const names = list
    .replaceAll(/\([^)]*\)/gu, "")
    .split(",")
    .map((item) => item.trim().toLowerCase().split(/\s+/u)[0] ?? "");
  return names.includes("all") ? [...TABLE_COMMANDS] : names;
}

function nameList(list: string): readonly string[] {
  return list
    .split(",")
    .map((item) => unquote(item.replace(/^\s*group\s+/iu, "")))
    .filter((item) => item !== "");
}

function unquote(name: string): string {
  return name.replaceAll(/[\s"]/gu, "").toLowerCase();
}

function unquoteIdent(name: string): string {
  return name.startsWith('"') ? name.slice(1, -1) : name.toLowerCase();
}

/**
 * The SQL files of a project the doctor reads for policies: the migration
 * folders, `supabase/schemas` and the generated `rls.out` files.
 */
export function projectPolicySources(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly PolicySource[] {
  const entries = [
    ...(config.doctor?.migrations ?? MIGRATION_DIRS),
    "supabase/schemas",
    ...outFiles(config.rls?.out),
  ];
  return pathSources(cwd, entries, files);
}

/** The SQL files under `entries`, each marked generated or written by hand. */
export function pathSources(
  cwd: string,
  entries: readonly string[],
  files: DoctorFiles = nodeFiles,
): readonly PolicySource[] {
  return [...new Set(sqlFiles(cwd, entries))].map((path) => {
    const text = files.read(path);
    return {
      file: rel(cwd, path),
      text,
      generated:
        permdockSchema(cwd, { path, text }) || isBetterSupabaseModule(text),
    };
  });
}

/** Every relation a clause reads in a `from` or `join`. */
function relationsRead(expr: unknown): readonly string[] {
  const out: string[] = [];
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [kind, node] of Object.entries(value)) {
      if (kind === "RangeVar") {
        const relation = readRelation(node);
        if (relation !== undefined) {
          out.push(`${relation.schema ?? "?"}.${relation.name}`.toLowerCase());
        }
        continue;
      }
      visit(node);
    }
  };
  visit(expr);
  return out;
}

function lineAt(statement: SqlNode, base: number, byte: number): number {
  if (byte < 0) {
    return base;
  }
  const index = charIndex(statement.text)(byte);
  return base + statement.text.slice(0, index).split("\n").length - 1;
}

/** Who may run which table command, as far as the scanned SQL says. */
export type Privileges = {
  /** Per `schema.table`, per role, the commands granted. */
  readonly tables: Map<string, Map<string, Set<string>>>;
  /** Tables a `create table` in the scanned files creates. */
  readonly created: Set<string>;
  /** Tables a `grant` or `revoke` names, so their privileges are stated. */
  readonly stated: Set<string>;
  /** Roles another role is granted to; they inherit what it holds. */
  readonly members: Set<string>;
  /** Per schema, the default privileges a new table gets. */
  readonly defaults: Map<string, Map<string, Set<string>>>;
};

/** Options for the policy rules. */
export type PolicyRuleOptions = {
  /**
   * Supabase grants every command on each new `public` table to `anon`,
   * `authenticated` and `service_role` unless default privileges say
   * otherwise.
   */
  readonly supabaseDefaults?: boolean;
};

function rolesOf(
  privileges: Privileges["tables"],
  table: string,
): Map<string, Set<string>> {
  let roles = privileges.get(table);
  if (roles === undefined) {
    roles = new Map();
    privileges.set(table, roles);
  }
  return roles;
}

function change(
  roles: Map<string, Set<string>>,
  grantees: readonly string[],
  commands: readonly string[],
  grant: boolean,
): void {
  for (const role of grantees) {
    let held = roles.get(role);
    if (held === undefined) {
      held = new Set();
      roles.set(role, held);
    }
    for (const command of commands) {
      if (grant) {
        held.add(command);
      } else {
        held.delete(command);
      }
    }
  }
}

/**
 * Applies one statement to `privileges`; true when it was a privilege
 * statement.
 */
function trackPrivileges(text: string, privileges: Privileges): boolean {
  const created = CREATE_TABLE.exec(text);
  if (created !== null) {
    const table = tableKey(unquote(group(created, 1)));
    const schema = table.slice(0, table.indexOf("."));
    privileges.created.add(table);
    const roles = rolesOf(privileges.tables, table);
    for (const [role, held] of privileges.defaults.get(schema) ?? []) {
      change(roles, [role], [...held], true);
    }
    return false;
  }
  const defaults = DEFAULT_PRIVILEGES.exec(text);
  if (defaults !== null) {
    for (const schema of nameList(group(defaults, 1))) {
      let roles = privileges.defaults.get(schema);
      if (roles === undefined) {
        roles = new Map();
        privileges.defaults.set(schema, roles);
      }
      change(
        roles,
        nameList(group(defaults, 4)),
        privilegeSet(group(defaults, 3)),
        group(defaults, 2).toLowerCase() === "grant",
      );
    }
    return true;
  }
  const all = ALL_TABLES.exec(text);
  if (all !== null) {
    const schemas = new Set(nameList(group(all, 3)));
    for (const table of privileges.created) {
      if (schemas.has(table.slice(0, table.indexOf(".")))) {
        privileges.stated.add(table);
        change(
          rolesOf(privileges.tables, table),
          nameList(group(all, 4)),
          privilegeSet(group(all, 2)),
          group(all, 1).toLowerCase() === "grant",
        );
      }
    }
    return true;
  }
  const grant = GRANT_TABLE.exec(text);
  const revoke = grant === null ? REVOKE_TABLE.exec(text) : null;
  const statement = grant ?? revoke;
  if (statement !== null) {
    for (const name of statement[2]?.split(",") ?? []) {
      const table = tableKey(unquote(name));
      privileges.stated.add(table);
      change(
        rolesOf(privileges.tables, table),
        nameList(group(statement, 3)),
        privilegeSet(group(statement, 1)),
        grant !== null,
      );
    }
    return true;
  }
  const member = GRANT_ROLE.exec(text);
  if (member !== null) {
    for (const role of nameList(group(member, 1))) {
      privileges.members.add(role);
    }
    return true;
  }
  return false;
}

/** The table command a policy's command needs the role to hold. */
function neededCommands(command: SqlPolicy["command"]): readonly string[] {
  return command === "all" ? TABLE_COMMANDS : [command];
}

function privilegeFindings(
  policy: FoundPolicy,
  privileges: Privileges,
  supabase: boolean,
): DoctorFinding[] {
  const known =
    privileges.created.has(policy.key) &&
    (privileges.stated.has(policy.key) ||
      (supabase && policy.key.startsWith("public.")));
  if (!known) {
    return [];
  }
  const roles = privileges.tables.get(policy.key);
  const everyone = roles?.get("public") ?? new Set<string>();
  const needed = neededCommands(policy.command);
  return policy.roles
    .map((role) => role.toLowerCase())
    .filter(
      (role) =>
        !UNCHECKED_ROLES.has(role) &&
        !privileges.members.has(role) &&
        !needed.some(
          (command) =>
            everyone.has(command) || roles?.get(role)?.has(command) === true,
        ),
    )
    .map((role) => {
      const what =
        policy.command === "all"
          ? "select, insert, update or delete"
          : policy.command;
      return {
        code: "PD152",
        severity: "warning" as const,
        target: `${policy.file}:${policy.key}:${policy.name}:${role}`,
        message: `${policy.file}:${String(policy.line)} ${policy.permissive ? "permissive" : "restrictive"} ${policy.command} policy ${policy.name} on ${policy.key} is for ${role}, which holds no ${what} privilege on ${policy.key}, so Postgres refuses the command before the policy applies`,
        fix: `grant ${policy.command === "all" ? "the commands the policy is for" : policy.command} on table ${policy.key} to ${role}, or drop ${role} from the policy`,
      };
    });
}

export type Scan = {
  readonly policies: readonly FoundPolicy[];
  readonly privileges: Privileges;
  /**
   * The first column of each full btree index, primary key and unique key, per
   * table.
   */
  readonly leads: ReadonlyMap<string, ReadonlySet<string>>;
  readonly duplicates: readonly DoctorFinding[];
};

function addLead(
  leads: Map<string, Set<string>>,
  table: string,
  column: string,
): void {
  const key = tableKey(table.replaceAll(/\s/gu, ""));
  let set = leads.get(key);
  if (set === undefined) {
    set = new Set();
    leads.set(key, set);
  }
  set.add(unquote(column));
}

/**
 * Whether an index serves an unfiltered read on its first column: a btree that
 * is not partial, or whose only predicate is `<column> is not null`.
 */
function servesEveryRow(text: string, column: string): boolean {
  const method = /\)?\s*using\s+(\w+)\s*\(/iu.exec(text);
  if (method !== null && group(method, 1).toLowerCase() !== "btree") {
    return false;
  }
  const where = /\bwhere\b([\s\S]*?);?\s*$/iu.exec(text);
  if (where === null) {
    return true;
  }
  const predicate = group(where, 1)
    .replaceAll(/[\s()"]/gu, "")
    .toLowerCase();
  return predicate === `${unquote(column)}isnotnull`;
}

function keyLeads(text: string, leads: Map<string, Set<string>>): void {
  const index = CREATE_INDEX.exec(text);
  if (index !== null) {
    if (servesEveryRow(text, group(index, 2))) {
      addLead(leads, group(index, 1), group(index, 2));
    }
    return;
  }
  const table = CREATE_TABLE.exec(text) ?? ALTER_TABLE.exec(text);
  if (table === null) {
    return;
  }
  const name = group(table, 1);
  for (const match of text.matchAll(KEY_LIST)) {
    addLead(leads, name, group(match, 1));
  }
  if (CREATE_TABLE.test(text)) {
    const body = text.slice(text.indexOf("("));
    for (const match of body.matchAll(COLUMN_KEY)) {
      const column = group(match, 1);
      if (!/^(?:primary|unique|constraint|check|foreign)$/iu.test(column)) {
        addLead(leads, name, column);
      }
    }
  }
}

/**
 * The first column of each full btree index (or one partial only on `col is not
 * null`), primary key and unique key `sqls` create, per `schema.table`,
 * generated indexes included.
 */
export function indexLeads(
  sqls: readonly string[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const leads = new Map<string, Set<string>>();
  for (const sql of sqls) {
    for (const statement of sqlStatements(sql)) {
      keyLeads(statement.text.trimStart(), leads);
    }
  }
  return leads;
}

/**
 * One stream of statements applied in order: the declarative schema files, the
 * migrations, or the generated output. Each keeps its own policy names.
 */
function streamOf(source: PolicySource): string {
  if (source.generated) {
    return `generated:${source.file}`;
  }
  return source.file.includes("supabase/schemas/") ? "schemas" : "migrations";
}

/**
 * Forgets the policy names of a dropped table; deleting while iterating a Map
 * is safe.
 */
function forgetTable(names: Map<string, unknown>, table: string): void {
  for (const key of names.keys()) {
    if (key.startsWith(`${table}:`)) {
      names.delete(key);
    }
  }
}

/** The `using` and `with check` an `alter policy` statement sets. */
async function alteredClauses(
  text: string,
): Promise<Pick<SqlPolicy, "using" | "check"> | undefined> {
  let nodes: readonly SqlNode[];
  try {
    nodes = await parseSqlFile(text);
  } catch (error) {
    if (error instanceof SqlSyntaxError) {
      return undefined;
    }
    throw error;
  }
  const node = nodes[0];
  if (node?.kind !== "AlterPolicyStmt") {
    return undefined;
  }
  const policy = readPolicy({ ...node, kind: "CreatePolicyStmt" });
  return policy === undefined
    ? undefined
    : {
        ...(policy.using === undefined ? {} : { using: policy.using }),
        ...(policy.check === undefined ? {} : { check: policy.check }),
      };
}

async function scan(
  sources: readonly PolicySource[],
  schema: string,
  supabase: boolean,
): Promise<Scan> {
  const privileges: Privileges = {
    tables: new Map(),
    created: new Set(),
    stated: new Set(),
    members: new Set(),
    defaults: new Map(
      supabase
        ? [
            [
              "public",
              new Map(
                SUPABASE_DEFAULT_ROLES.map((role) => [
                  role,
                  new Set<string>(TABLE_COMMANDS),
                ]),
              ),
            ],
          ]
        : [],
    ),
  };
  const policies: FoundPolicy[] = [];
  const leads = new Map<string, Set<string>>();
  const duplicates: DoctorFinding[] = [];
  const named = new Map<string, Map<string, string>>();
  // Per stream and `schema.table:name`, the index in `policies` of the
  // statement that last defined the policy.
  const live = new Map<string, Map<string, number>>();
  const supersede = (defined: Map<string, number>, nameKey: string): void => {
    const index = defined.get(nameKey) ?? -1;
    const found = policies[index];
    if (found !== undefined) {
      policies[index] = { ...found, superseded: true };
    }
    defined.delete(nameKey);
  };
  const supersedeTable = (
    defined: Map<string, number>,
    table: string,
  ): void => {
    // Deleting while iterating a Map is safe.
    for (const key of defined.keys()) {
      if (key.startsWith(`${table}:`)) {
        supersede(defined, key);
      }
    }
  };
  for (const source of sources) {
    const stream = streamOf(source);
    let names = named.get(stream);
    if (names === undefined) {
      names = new Map();
      named.set(stream, names);
    }
    let defined = live.get(stream);
    if (defined === undefined) {
      defined = new Map();
      live.set(stream, defined);
    }
    for (const statement of sqlStatements(source.text)) {
      const text = statement.text.trimStart();
      keyLeads(text, leads);
      if (trackPrivileges(text, privileges)) {
        continue;
      }
      const drop = DROP_POLICY.exec(text);
      if (drop !== null) {
        const dropped = `${tableKey(unquote(group(drop, 2)))}:${unquoteIdent(group(drop, 1))}`;
        names.delete(dropped);
        supersede(defined, dropped);
        continue;
      }
      const rename = RENAME_POLICY.exec(text);
      if (rename !== null) {
        const table = tableKey(unquote(group(rename, 2)));
        const from = `${table}:${unquoteIdent(group(rename, 1))}`;
        const at = names.get(from);
        names.delete(from);
        if (at !== undefined) {
          names.set(`${table}:${unquoteIdent(group(rename, 3))}`, at);
        }
        const index = defined.get(from);
        defined.delete(from);
        if (index !== undefined) {
          defined.set(`${table}:${unquoteIdent(group(rename, 3))}`, index);
        }
        continue;
      }
      const dropTable = DROP_TABLE.exec(text);
      if (dropTable !== null) {
        const table = tableKey(unquote(group(dropTable, 1)));
        forgetTable(names, table);
        supersedeTable(defined, table);
        continue;
      }
      const alter = ALTER_POLICY.exec(text);
      if (alter !== null) {
        const nameKey = `${tableKey(unquote(group(alter, 2)))}:${unquoteIdent(group(alter, 1))}`;
        const index = defined.get(nameKey);
        const earlier = index === undefined ? undefined : policies[index];
        const altered =
          earlier === undefined ? undefined : await alteredClauses(text);
        if (
          index !== undefined &&
          earlier !== undefined &&
          altered !== undefined
        ) {
          // The policy keeps the place and line of its `create policy`; the
          // clause the alter replaces is gone from the database.
          const using = altered.using ?? earlier.using;
          const check = altered.check ?? earlier.check;
          policies[index] = {
            ...earlier,
            ...(using === undefined ? {} : { using }),
            ...(check === undefined ? {} : { check }),
            predicates: [
              ...tenantPredicates(using, schema),
              ...tenantPredicates(check, schema),
            ].map((item) => ({ ...item, location: -1 })),
          };
        }
        continue;
      }
      if (!/^create\s+policy\b/iu.test(text)) {
        continue;
      }
      let nodes: readonly SqlNode[];
      try {
        nodes = await parseSqlFile(text);
      } catch (error) {
        if (error instanceof SqlSyntaxError) {
          continue;
        }
        throw error;
      }
      const node = nodes[0];
      const policy = node === undefined ? undefined : readPolicy(node);
      if (node === undefined || policy === undefined) {
        continue;
      }
      const leading = statement.text.length - text.length;
      const line =
        statement.line +
        statement.text.slice(0, leading).split("\n").length -
        1;
      const key = `${policy.schema}.${policy.table}`.toLowerCase();
      const where = `${source.file}:${String(line)}`;
      const nameKey = `${key}:${policy.name}`;
      const earlier = names.get(nameKey);
      if (earlier !== undefined) {
        duplicates.push({
          code: "PD150",
          severity: "error",
          target: `${source.file}:${key}:${policy.name}`,
          message: `${where} creates policy ${policy.name} on ${key}, which ${earlier} already created, so the migration fails with policy already exists`,
          fix: `give the policy its own name, or drop policy if exists ${policy.name} on ${key} before it`,
        });
      }
      names.set(nameKey, where);
      supersede(defined, nameKey);
      defined.set(nameKey, policies.length);
      const predicates = [
        ...tenantPredicates(policy.using, schema),
        ...tenantPredicates(policy.check, schema),
      ].map((item) => ({
        ...item,
        location: item.location < 0 ? -1 : lineAt(node, line, item.location),
      }));
      policies.push({
        ...policy,
        file: source.file,
        line,
        generated: source.generated,
        key,
        predicates,
        reads: [...relationsRead(policy.using), ...relationsRead(policy.check)],
      });
    }
  }
  return { policies, privileges, leads, duplicates };
}

function shapeFindings(policy: FoundPolicy, scanned: Scan): DoctorFinding[] {
  if (policy.generated || policy.superseded === true) {
    return [];
  }
  const slow = policy.predicates.filter((item) => item.form === "subquery");
  return slow.map((item) => {
    const indexed =
      scanned.leads.get(policy.key)?.has(item.column.toLowerCase()) === true;
    return {
      code: "PD146",
      severity: "warning",
      target: `${policy.file}:${policy.key}:${policy.name}:${item.column}`,
      message: `${policy.file}:${String(item.location < 0 ? policy.line : item.location)} policy ${policy.name} on ${policy.key} tests ${item.column} ${item.written ?? "in"} (select ${item.helper}(...)), which Postgres plans as a hashed SubPlan filter, so a read without its own ${item.column} filter scans the table`,
      fix: indexed
        ? `write ${item.column} = any(array(select ${item.helper}(...))): the helper runs once and the index on ${item.column} serves the array; permdock rls migrate --rewrite-shape rewrites every such policy`
        : `create index on ${policy.key} (${item.column}), then write ${item.column} = any(array(select ${item.helper}(...))); permdock rls migrate --rewrite-shape rewrites the policy once the index exists`,
    };
  });
}

function indexFindings(policy: FoundPolicy, scanned: Scan): DoctorFinding[] {
  if (policy.generated || policy.superseded === true) {
    return [];
  }
  const columns = [...new Set(policy.predicates.map((item) => item.column))];
  return columns
    .filter(
      (column) =>
        scanned.leads.get(policy.key)?.has(column.toLowerCase()) !== true,
    )
    .map((column) => ({
      code: "PD147",
      severity: "warning" as const,
      target: `${policy.key}.${column}`,
      message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.key} tests ${column} against a PermDock helper, and no index leads with ${column}, so Postgres filters every row`,
      fix: `create index on ${policy.key} (${column}); with rls.helpersOnly, permdock generate --only rls writes it into the indexes part. ${indexLockNote(policy.key, column)}`,
    }));
}

/**
 * How to add an index to a large table without blocking its writes: `create
 * index` holds a lock that blocks writes while it builds, and Supabase
 * Branching runs each migration file in one transaction, where `concurrently`
 * fails. `supabase migration up` applies it (CLI 3.5.0 and later).
 */
export function indexLockNote(table: string, column: string): string {
  const name = `${table.slice(table.indexOf(".") + 1)}_${column}_idx`;
  return `On a large table, build it first with create index concurrently if not exists ${name} on ${table} (${column}) against the database, then commit create index if not exists ${name} on ${table} (${column}) in a migration: create index blocks writes while it builds, and Supabase Branching runs each migration file in one transaction, where concurrently fails`;
}

/** The clauses Postgres accepts for each command, and the one a grant needs. */
function clauseFindings(policy: FoundPolicy): DoctorFinding[] {
  const where = `${policy.file}:${String(policy.line)}`;
  const target = `${policy.file}:${policy.key}:${policy.name}`;
  const out: DoctorFinding[] = [];
  if (policy.command === "insert" && policy.using !== undefined) {
    out.push({
      code: "PD148",
      severity: "error",
      target,
      message: `${where} insert policy ${policy.name} on ${policy.key} has using, which Postgres rejects: only with check applies to insert`,
      fix: "move the condition into with check (...)",
    });
  }
  if (
    (policy.command === "select" || policy.command === "delete") &&
    policy.check !== undefined
  ) {
    out.push({
      code: "PD148",
      severity: "error",
      target,
      message: `${where} ${policy.command} policy ${policy.name} on ${policy.key} has with check, which Postgres rejects for ${policy.command}`,
      fix: "move the condition into using (...)",
    });
  }
  const noUsing = policy.using === undefined;
  const noCheck = policy.check === undefined;
  const needed = ((): boolean => {
    switch (policy.command) {
      case "insert":
        return noCheck;
      case "select":
      case "delete":
        return noUsing;
      case "update":
        return policy.permissive ? noUsing : noUsing && noCheck;
      case "all":
        return noUsing && noCheck;
      default: {
        const unhandled: never = policy.command;
        return unhandled;
      }
    }
  })();
  if (needed && out.length === 0) {
    const clause = policy.command === "insert" ? "with check" : "using";
    out.push({
      code: "PD149",
      severity: "warning",
      target,
      message: policy.permissive
        ? `${where} permissive ${policy.command} policy ${policy.name} on ${policy.key} has no ${clause}, so it grants nothing`
        : `${where} restrictive ${policy.command} policy ${policy.name} on ${policy.key} has no ${clause}, so it restricts nothing`,
      fix: `state the condition in ${clause} (...); write ${clause} (true) when every row is meant`,
    });
  }
  return out;
}

function selfReadFindings(policy: FoundPolicy): DoctorFinding[] {
  const own = policy.key;
  const bare = `?.${policy.table.toLowerCase()}`;
  const reads = policy.reads.some(
    (read) => read === own || (read === bare && policy.schema === "public"),
  );
  return reads
    ? [
        {
          code: "PD151",
          severity: "error",
          target: `${policy.file}:${policy.key}:${policy.name}`,
          message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.key} reads ${policy.key} itself, so every query on it fails with 42P17 infinite recursion detected in policy`,
          fix: `read ${policy.key} inside a security definer function, such as the member_<scope>_ids() helper permdock generate writes, and call it from the policy`,
        },
      ]
    : [];
}

/** Every column a clause names, without its table, lower case. */
function columnsRead(expr: unknown): ReadonlySet<string> {
  const out = new Set<string>();
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [kind, node] of Object.entries(value)) {
      if (
        kind === "ColumnRef" &&
        isRecord(node) &&
        Array.isArray(node["fields"])
      ) {
        const last: unknown = node["fields"].at(-1);
        const string: unknown = isRecord(last) ? last["String"] : undefined;
        if (isRecord(string) && typeof string["sval"] === "string") {
          out.add(string["sval"].toLowerCase());
        }
        continue;
      }
      visit(node);
    }
  };
  visit(expr);
  return out;
}

/** Whether a clause calls `storage.foldername(...)`. */
function callsFoldername(expr: unknown): boolean {
  let found = false;
  const visit = (value: unknown): void => {
    if (found) {
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [kind, node] of Object.entries(value)) {
      if (
        kind === "FuncCall" &&
        isRecord(node) &&
        Array.isArray(node["funcname"])
      ) {
        const parts = node["funcname"].flatMap((part: unknown) => {
          const string: unknown = isRecord(part) ? part["String"] : undefined;
          return isRecord(string) && typeof string["sval"] === "string"
            ? [string["sval"].toLowerCase()]
            : [];
        });
        if (parts.join(".") === "storage.foldername") {
          found = true;
          return;
        }
      }
      visit(node);
    }
  };
  visit(expr);
  return found;
}

/**
 * Realtime checks a channel against a probe row that carries only `topic` and
 * `extension`, so a condition on `payload` or `event` never sees a message.
 */
function realtimeFindings(policy: FoundPolicy): DoctorFinding[] {
  if (policy.key !== "realtime.messages") {
    return [];
  }
  const read = new Set([
    ...columnsRead(policy.using),
    ...columnsRead(policy.check),
  ]);
  const columns = ["payload", "event"].filter((column) => read.has(column));
  return columns.length === 0
    ? []
    : [
        {
          code: "PD153",
          severity: "error",
          target: `${policy.file}:${policy.key}:${policy.name}`,
          message: `${policy.file}:${String(policy.line)} policy ${policy.name} on realtime.messages tests ${columns.join(" and ")}, which Realtime never fills: it authorizes a channel with a probe row that holds only topic and extension, so the condition never sees a message`,
          fix: "decide on (select realtime.topic()) and extension alone, and put what payload or event would select into the topic, such as 'org:<id>:<feature>'",
        },
      ];
}

function foldernameFindings(policy: FoundPolicy): DoctorFinding[] {
  if (
    policy.key !== "storage.objects" ||
    !(callsFoldername(policy.using) || callsFoldername(policy.check))
  ) {
    return [];
  }
  return [
    {
      code: "PD154",
      severity: "warning",
      target: `${policy.file}:${policy.key}:${policy.name}`,
      message: `${policy.file}:${String(policy.line)} policy ${policy.name} on storage.objects calls storage.foldername(name), a PL/pgSQL function Postgres cannot inline, so every object a query reads pays a call: about 98 ms per 100,000 objects against 8 ms for split_part`,
      fix: policy.generated
        ? "regenerate with permdock generate --only rls, which writes split_part(name, '/', n)"
        : "write split_part(name, '/', n) for (storage.foldername(name))[n] when the name always has a folder there, or path_tokens[n]; (case when length(name) - length(replace(name, '/', '')) >= n then split_part(name, '/', n) end) returns null for a shallower name, as foldername does",
    },
  ];
}

/**
 * PD146 to PD154 over `sources`: the policy shape, the index under a tenant
 * predicate, the clauses of each command, a policy that grants nothing,
 * duplicate names, a policy that reads its own table, a policy for a role
 * without the table privilege its command needs, a Realtime policy on payload
 * or event, and a Storage policy that calls `storage.foldername`.
 */
export async function policyRuleFindings(
  sources: readonly PolicySource[],
  schema: string = PERMDOCK_SCHEMA,
  options: PolicyRuleOptions = {},
): Promise<readonly DoctorFinding[]> {
  const supabase = options.supabaseDefaults === true;
  return scanFindings(await scan(sources, schema, supabase), supabase);
}

function scanFindings(
  scanned: Scan,
  supabase: boolean,
): readonly DoctorFinding[] {
  const byCode = new Map<string, DoctorFinding[]>(
    POLICY_RULE_CODES.map((code) => [code, []]),
  );
  for (const policy of scanned.policies) {
    for (const finding of [
      ...shapeFindings(policy, scanned),
      ...indexFindings(policy, scanned),
      ...clockFindings(policy, scanned.leads, indexLockNote),
      ...clauseFindings(policy),
      ...selfReadFindings(policy),
      ...privilegeFindings(policy, scanned.privileges, supabase),
      ...realtimeFindings(policy),
      ...foldernameFindings(policy),
    ]) {
      byCode.get(finding.code)?.push(finding);
    }
  }
  byCode.get("PD150")?.push(...scanned.duplicates);
  for (const code of ["PD147", "PD160"]) {
    byCode.set(code, uniqueTargets(byCode.get(code) ?? []));
  }
  return POLICY_RULE_CODES.flatMap((code) => byCode.get(code) ?? []);
}

/** Whether the project runs on Supabase, whose default privileges apply. */
export function supabaseProject(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles,
): boolean {
  const dialect = config.rls?.dialect;
  if (dialect !== undefined) {
    return dialect === "supabase";
  }
  return files.exists(resolve(cwd, "supabase"));
}

export type ProjectScan = {
  readonly scanned: Scan;
  readonly findings: readonly DoctorFinding[];
};

const cache = new WeakMap<DoctorFiles, Map<string, Promise<ProjectScan>>>();

/**
 * The scan of the project's SQL and its `policyRuleFindings`, read once per
 * doctor run and shared by the policy checks.
 */
export function projectScan(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles,
): Promise<ProjectScan> {
  let byCwd = cache.get(files);
  if (byCwd === undefined) {
    byCwd = new Map();
    cache.set(files, byCwd);
  }
  const schema = config.rls?.schema ?? PERMDOCK_SCHEMA;
  const key = `${cwd}\0${schema}`;
  let found = byCwd.get(key);
  if (found === undefined) {
    const supabase = supabaseProject(cwd, config, files);
    found = scan(
      projectPolicySources(cwd, config, files),
      schema,
      supabase,
    ).then((scanned) => ({
      scanned,
      findings: scanFindings(scanned, supabase),
    }));
    byCwd.set(key, found);
  }
  return found;
}

async function projectPolicyFindings(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles,
): Promise<readonly DoctorFinding[]> {
  return (await projectScan(cwd, config, files)).findings;
}

/** One check of `POLICY_RULE_CODES` for the doctor table. */
export async function policyRule(
  code: PolicyRuleCode,
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): Promise<readonly DoctorFinding[]> {
  return (await projectPolicyFindings(cwd, config, files)).filter(
    (finding) => finding.code === code,
  );
}

const IDS_CALL = /\b(?:permitted|member)_\w+_id(?:s|_array)\b/iu;

/**
 * An index for each column a hand-written policy tests against a PermDock ids
 * helper, in either form. `permdock generate --helpers-only` writes them into
 * the indexes part, less the ones an index already leads with.
 */
export async function tenantIndexTargets(
  sources: readonly PolicySource[],
  schema: string = PERMDOCK_SCHEMA,
): Promise<
  readonly { readonly table: string; readonly columns: readonly string[] }[]
> {
  const out = new Map<string, { table: string; columns: string[] }>();
  for (const source of sources) {
    if (source.generated || !IDS_CALL.test(source.text)) {
      continue;
    }
    for (const statement of sqlStatements(source.text)) {
      const text = statement.text.trimStart();
      if (!/^create\s+policy\b/iu.test(text) || !IDS_CALL.test(text)) {
        continue;
      }
      let nodes: readonly SqlNode[];
      try {
        nodes = await parseSqlFile(text);
      } catch (error) {
        if (error instanceof SqlSyntaxError) {
          continue;
        }
        throw error;
      }
      const policy = nodes[0] === undefined ? undefined : readPolicy(nodes[0]);
      if (policy === undefined) {
        continue;
      }
      const table = `${policy.schema}.${policy.table}`;
      for (const item of [
        ...tenantPredicates(policy.using, schema),
        ...tenantPredicates(policy.check, schema),
      ]) {
        out.set(`${table}\0${item.column}`, { table, columns: [item.column] });
      }
    }
  }
  return [...out.values()];
}
