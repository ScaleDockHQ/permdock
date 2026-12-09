import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

import { scopeList } from "../../core/scopes.ts";
import { outFiles } from "../core/output-files.ts";
import { sqlFiles } from "../files.ts";
import { guardedTables } from "../rls/assignments.ts";
import { ownershipRules } from "../rls/ownership.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { group, sqlStatements } from "../sql/statements.ts";
import { policyOf } from "./inputs.ts";

function triggerPattern(name: string): RegExp {
  return new RegExp(
    String.raw`^create\s+(?:or\s+replace\s+)?trigger\s+"?${name}"?\s[\s\S]*?\bon\s+((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)`,
    "iu",
  );
}

/**
 * The tables a trigger called `name` is created on in the migrations and the
 * RLS generator output.
 */
export function triggeredTables(
  input: DoctorInput,
  name = "permdock_assignment",
): ReadonlySet<string> {
  const pattern = triggerPattern(name);
  const out = input.config.rls?.out ?? "rls.sql";
  const files = sqlFiles(input.cwd, [
    ...(input.config.doctor?.migrations ?? MIGRATION_DIRS),
    ...outFiles(out).filter((file) => file.endsWith(".sql")),
  ]);
  const tables = new Set<string>();
  for (const file of files) {
    for (const statement of sqlStatements(filesOf(input).read(file))) {
      const match = pattern.exec(statement.text);
      if (match !== null) {
        tables.add(tableKey(group(match, 1)));
      }
    }
  }
  return tables;
}

/**
 * PD064: `rls.assignments` guards a table (a membership table, the global-roles
 * table or a listed table) that no `permdock_assignment` trigger is created on
 * in the migrations or the the RLS generator output, so a client may write any
 * role there.
 */
export async function pd064(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  if (input.config.rls?.assignments === undefined) {
    return [];
  }
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const scopes = scopeList(policy.scopes);
  if ((ownershipRules(policy, scopes)?.assigns.length ?? 0) === 0) {
    return [];
  }
  const found = triggeredTables(input);
  return guardedTables(input.config, scopes)
    .filter((table) => !found.has(tableKey(table)))
    .map((table) => ({
      code: "PD064",
      severity: "warning" as const,
      message: `rls.assignments guards ${table}, but no migration creates its permdock_assignment trigger, so a client may write any role there`,
      fix: "run permdock generate --only rls and apply its output in a migration, or set rls.out or doctor.migrations to where it lives",
    }));
}
