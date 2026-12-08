import type {
  DoctorFiles,
  DoctorFinding,
  DoctorInput,
} from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";
import type { Privileges } from "./policy-rules.ts";

import { scopeList } from "../../core/scopes.ts";
import { guardedTables } from "../rls/assignments.ts";
import { ownershipRules } from "../rls/ownership.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { memberForTable } from "../sql/names.ts";
import { membershipSourcesOf } from "../sql/sources.ts";
import { policyOf } from "./inputs.ts";
import { projectScan, supabaseProject } from "./policy-rules.ts";

/** A permissive policy that lets a role insert or update rows of a table. */
export type TableWriter = {
  readonly table: string;
  readonly policy: string;
  readonly file: string;
  readonly line: number;
  readonly role: string;
  readonly command: "insert" | "update";
};

/** Roles that bypass row level security or own the tables. */
const BYPASS_ROLES = new Set([
  "postgres",
  "service_role",
  "supabase_admin",
  "supabase_auth_admin",
]);

/**
 * Whether `role` may hold `command` on `table`: true unless the statements
 * create the table and state its privileges, and none reaches the role.
 */
function holds(
  privileges: Privileges,
  table: string,
  role: string,
  command: string,
  supabase: boolean,
): boolean {
  const known =
    privileges.created.has(table) &&
    (privileges.stated.has(table) || (supabase && table.startsWith("public.")));
  if (!known || privileges.members.has(role)) {
    return true;
  }
  const roles = privileges.tables.get(table);
  if (roles?.get("public")?.has(command) === true) {
    return true;
  }
  if (role === "public") {
    return [...(roles?.values() ?? [])].some((set) => set.has(command));
  }
  return roles?.get(role)?.has(command) === true;
}

/**
 * The permissive policies, as the project's SQL leaves them, that let a role
 * other than an owner or a bypass role insert or update rows of `tables`
 * (`schema.table`, lower case). A role the statements show holds no insert or
 * update privilege on the table is left out; `to public` counts as everyone.
 * Generated policies count too.
 */
export async function tableWriters(
  cwd: string,
  config: PermDockConfig,
  tables: ReadonlySet<string>,
  files: DoctorFiles,
): Promise<readonly TableWriter[]> {
  const { scanned } = await projectScan(cwd, config, files);
  const supabase = supabaseProject(cwd, config, files);
  const out: TableWriter[] = [];
  for (const policy of scanned.policies) {
    if (
      policy.superseded === true ||
      !policy.permissive ||
      !tables.has(policy.key)
    ) {
      continue;
    }
    const commands = (["insert", "update"] as const).filter(
      (command) => policy.command === "all" || policy.command === command,
    );
    const roles = policy.roles.length === 0 ? ["public"] : policy.roles;
    for (const role of roles.map((item) => item.toLowerCase())) {
      out.push(
        ...commands
          .filter(
            (command) =>
              !BYPASS_ROLES.has(role) &&
              holds(scanned.privileges, policy.key, role, command, supabase),
          )
          .map((command) => ({
            table: policy.key,
            policy: policy.name,
            file: policy.file,
            line: policy.line,
            role,
            command,
          })),
      );
    }
  }
  return out;
}

/**
 * The membership tables of the policy's scopes: each scope's `rls.memberships`
 * table and the table of every membership source (`rls.membershipSources` or
 * `supabase.hook.memberships`, a better-supabase block's table included) whose
 * rows carry a role column.
 */
function membershipTables(
  config: PermDockConfig,
  scopes: ReturnType<typeof scopeList>,
): ReadonlySet<string> {
  const memberships = config.rls?.memberships;
  const mapped = scopes.flatMap((scope) => {
    const table = memberForTable(
      { scopes, ...(memberships === undefined ? {} : { memberships }) },
      scope.name,
    );
    return table === undefined ? [] : [table.table];
  });
  // A source whose rows hold fixed roles has no role column a writer could set.
  const sourced = membershipSourcesOf(config)
    .filter((source) => {
      const roles = source.sql.stream?.roles;
      return !(typeof roles === "object" && roles !== null && "value" in roles);
    })
    .map((source) => source.sql.table);
  return new Set(
    [...mapped, ...sourced].map((table) => tableKey(table.replaceAll('"', ""))),
  );
}

/**
 * PD157: a client role may insert or update rows of a membership table while
 * nothing limits the role a row may hold: the policy declares no `assigns`, or
 * `rls.assignments` does not guard the table. A member allowed to write
 * memberships can then give themselves any role, the owner's included.
 */
export async function pd157(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const scopes = scopeList(policy.scopes);
  const tables = membershipTables(input.config, scopes);
  if (tables.size === 0) {
    return [];
  }
  const assigns = ownershipRules(policy, scopes)?.assigns.length ?? 0;
  const guarded = new Set(
    guardedTables(input.config, scopes).map((table) =>
      tableKey(table.replaceAll('"', "")),
    ),
  );
  const writers = await tableWriters(
    input.cwd,
    input.config,
    tables,
    filesOf(input),
  );
  const reported = new Set<string>();
  const out: DoctorFinding[] = [];
  for (const writer of writers) {
    if (
      (assigns > 0 && guarded.has(writer.table)) ||
      reported.has(writer.table)
    ) {
      continue;
    }
    reported.add(writer.table);
    const missing =
      assigns === 0
        ? "no role declares assigns"
        : "rls.assignments does not guard it";
    out.push({
      code: "PD157",
      severity: "warning",
      target: writer.table,
      message: `${writer.file}:${String(writer.line)} policy ${writer.policy} lets ${writer.role} ${writer.command} rows of the membership table ${writer.table}, and ${missing}, so a member who may write memberships can give themselves any role, the owner's included`,
      fix: `declare what each role may hand out (role("admin", { on: "<scope>", assigns: ["member"] })) and keep a holder with min: 1 on the managing role, then set rls.assignments (true, or list ${writer.table} in rls.assignments.tables) so permdock generate --only rls writes the permdock_assignment trigger on it; or revoke insert and update on ${writer.table} from ${writer.role} and write memberships through a security definer function that checks the role`,
    });
  }
  return out;
}
