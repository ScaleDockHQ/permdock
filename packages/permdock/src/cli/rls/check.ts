import { existsSync } from "node:fs";
import { resolve } from "node:path";

import type { CommandResult } from "../core/result.ts";
import type { SqlConnect } from "../pg.ts";
import type { DoctorFinding } from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";
import type { DryRunReport } from "./dry-run.ts";

import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import { DOCS_BASE } from "../core/docs-base.ts";
import { findingOf } from "../core/output.ts";
import { pathSources, policyRuleFindings } from "../doctor/policy-rules.ts";
import { pd047, pd051, pd052 } from "../doctor/sql.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { dryRunPolicies, livePolicies } from "./dry-run.ts";

export type RlsCheckInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  /** SQL files or folders; the migration and schema folders when empty. */
  readonly sql: readonly string[];
  readonly json: boolean;
  /** With `connect`: create each policy against this database and roll back. */
  readonly db?: string;
  readonly connect?: SqlConnect;
};

export type RlsCheckReport = {
  readonly files: number;
  readonly findings: readonly DoctorFinding[];
  /** Static findings at error severity plus the policies Postgres refused. */
  readonly errors: number;
  readonly warnings: number;
  /** Present with a database: the policies created and rolled back. */
  readonly dryRun?: DryRunReport;
};

/**
 * `permdock rls check`: the doctor's policy rules over the SQL files alone,
 * with no database and no policy module. It reads each `create policy` and
 * reports the shape of its tenant predicate (PD146), the index under it
 * (PD147), the clauses of its command (PD148), a policy that grants nothing
 * (PD149), a duplicate name (PD150), a read of its own table (PD151), a role
 * without the table privilege its command needs (PD152), per-row `auth.uid()`
 * (PD051), an update without `with check` (PD052) and reads of `user_metadata`
 * (PD047). With a database it also creates every policy the files leave in
 * place, each in a transaction it rolls back, and reports the error Postgres
 * gives (R7). Exits 1 on an error.
 */
export async function runRlsCheck(
  input: RlsCheckInput,
): Promise<CommandResult> {
  const missing = input.sql.filter(
    (path) => !existsSync(resolve(input.cwd, path)),
  );
  if (missing.length > 0) {
    return {
      code: 2,
      output: `rls check --sql: ${missing.join(", ")} does not exist`,
    };
  }
  const entries =
    input.sql.length === 0
      ? [...(input.config.doctor?.migrations ?? MIGRATION_DIRS)]
      : input.sql;
  const sources = pathSources(input.cwd, entries);
  const scoped: PermDockConfig = {
    ...input.config,
    doctor: { ...input.config.doctor, migrations: entries },
    rls: {
      ...input.config.rls,
      dialect: input.config.rls?.dialect ?? "supabase",
    },
  };
  const findings = [
    ...pd047(input.cwd, scoped),
    ...(await pd051(input.cwd, scoped)),
    ...(await pd052(input.cwd, scoped)),
    ...(await policyRuleFindings(
      sources,
      input.config.rls?.schema ?? PERMDOCK_SCHEMA,
      { supabaseDefaults: scoped.rls?.dialect === "supabase" },
    )),
  ];
  const dryRun =
    input.db === undefined || input.connect === undefined
      ? undefined
      : await dryRunPolicies(
          input.db,
          input.connect,
          await livePolicies(sources),
        );
  const errors =
    findings.filter((item) => item.severity === "error").length +
    (dryRun?.failures.length ?? 0);
  const warnings = findings.filter(
    (item) => item.severity === "warning",
  ).length;
  const report: RlsCheckReport = {
    files: sources.length,
    findings,
    errors,
    warnings,
    ...(dryRun === undefined ? {} : { dryRun }),
  };
  const ran =
    dryRun === undefined
      ? ""
      : `; ${String(dryRun.policies)} policies created against the database and rolled back, ${String(dryRun.failures.length)} refused`;
  const text = [
    ...findings.map(
      (item) =>
        `${item.code} ${item.severity}: ${item.message}\n  fix: ${item.fix}`,
    ),
    ...(dryRun?.failures ?? []).map(
      (item) =>
        `rls check: ${item.file}:${String(item.line)} policy ${item.name} on ${item.table}: Postgres refused it${item.code === undefined ? "" : ` (${item.code})`}: ${item.error}`,
    ),
    `rls check: ${String(sources.length)} file(s), ${String(errors)} error(s), ${String(warnings)} warning(s)${ran}`,
  ].join("\n");
  return {
    code: errors > 0 ? 1 : 0,
    output: input.json ? JSON.stringify(report, undefined, 2) : text,
    data: report,
    findings: findings.map((item) =>
      findingOf({ ...item, docs: `${DOCS_BASE}/doctor#checks` }),
    ),
  };
}
