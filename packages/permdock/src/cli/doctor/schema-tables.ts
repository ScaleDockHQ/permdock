import type { Policy } from "../../index.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";
import type { SchemaTables } from "../sql/schema-tables.ts";
import type { PermDockConfig } from "../types.ts";

import { buildContext } from "../rls/generate-context.ts";
import { generateOptions, isRefusal } from "../rls/generate-options.ts";
import { inheritTargets } from "../rls/rows.ts";
import { compileGrants } from "../sql/compile.ts";
import {
  missingColumnFact,
  missingPolicyColumns,
  schemaColumnsOf,
} from "../sql/policy-columns.ts";
import {
  schemaDefaults,
  schemaTables,
  withSchemaDefaults,
} from "../sql/schema-tables.ts";
import { tableNames } from "../sql/tables.ts";
import { supabaseConfig } from "../supabase-config.ts";
import { policyOf } from "./inputs.ts";

/** The row columns the generated policies filter on, or none when it fails. */
async function policyRowColumns(
  cwd: string,
  given: PermDockConfig,
  policy: Policy,
  tables: SchemaTables,
): Promise<Parameters<typeof missingPolicyColumns>[0]> {
  const config = await withSchemaDefaults(
    cwd,
    given,
    policy,
    Promise.resolve(tables),
  );
  const generate = {
    cwd,
    config,
    target: "sql",
    dialect: config.rls?.dialect ?? "supabase",
    rbac: false,
    check: false,
    skipClosures: true,
    inlineFunctions: false,
    io: { stdout: () => undefined, stderr: () => undefined },
  } as const;
  try {
    const options = generateOptions(generate);
    const built = isRefusal(options)
      ? options
      : buildContext(generate, policy, options);
    if (isRefusal(built) || config.rls?.helpersOnly === true) {
      return [];
    }
    return compileGrants(
      policy,
      built.ctx,
      tableNames(config.rls?.tables),
      [],
      true,
      config.rls?.rowHelpers !== undefined || inheritTargets(policy).length > 0,
    ).rowColumns;
  } catch {
    return [];
  }
}

/**
 * PD134: a resource with no `rls.tables` entry whose table the schema files
 * create under neither its verbatim name nor its snake_case plural, and a
 * column the policies filter on that the bound table does not have.
 */
export async function pd134(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  if (input.config.rls === undefined) {
    return [];
  }
  const tables = await (input.schemaTables?.() ?? schemaTables(input.cwd));
  if (tables.size === 0) {
    return [];
  }
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const columns = missingPolicyColumns(
    await policyRowColumns(input.cwd, input.config, policy, tables),
    schemaColumnsOf(tables),
  ).map((missing): DoctorFinding => ({
    code: "PD134",
    severity: missing.snake === undefined ? "info" : "warning",
    target: `${missing.resource}.${missing.column}`,
    message: `${missingColumnFact(missing)}, so the generated policies name a column that may not exist`,
    fix:
      missing.snake === undefined
        ? `add the column ${missing.column} to the table, or name the field after the column the table has`
        : `policies use a field name as the column name: rename the field ${missing.column} to ${missing.snake}; permdock generate --only rls refuses until then`,
  }));
  const unknown = schemaDefaults(input.config, policy, tables).unknown.map(
    ({ resource, tried }): DoctorFinding => ({
      code: "PD134",
      severity: "info",
      target: `rls.tables.${resource}`,
      message: `no schema file creates a table for resource '${resource}' (tried ${tried.map((name) => `public.${name}`).join(" and ")}), so its policies name a table that may not exist`,
      fix: `map it in rls.tables: ${resource}: "schema.table", or ${resource}: false when it has no table`,
    }),
  );
  return [...unknown, ...columns];
}

/**
 * PD135: a pg-delta project that writes the `role_permissions` rows as data
 * migrations, where `rls.seeds: 'view'` keeps them in the declarative files.
 */
export function pd135(input: DoctorInput): readonly DoctorFinding[] {
  const rls = input.config.rls;
  if (
    rls === undefined ||
    rls.seeds !== undefined ||
    rls.staticGrants === "ref" ||
    !(
      input.config.supabase?.schemas === "pg-delta" ||
      supabaseConfig(input.cwd).pgDelta?.enabled === true
    )
  ) {
    return [];
  }
  return [
    {
      code: "PD135",
      severity: "info",
      target: "rls.seeds",
      message:
        "the project is declarative (pg-delta), and the role_permissions rows go in a data migration that grows with every policy change",
      fix: "set rls.seeds: 'view': the rows become a view in the helpers part, which pg-delta diffs like the rest of the schema",
    },
  ];
}
