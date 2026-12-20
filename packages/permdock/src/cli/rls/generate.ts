import type { ExitCode } from "../core/errors.ts";
import type { CompiledPolicy } from "../sql/compile.ts";
import type { RlsExplain } from "./explain.ts";
import type { RlsGenerateInput } from "./generate-options.ts";
import type { RolePermission } from "./helpers.ts";
import type { IndexTarget } from "./indexes.ts";
import type { RowConditionCoverage } from "./row-coverage.ts";
import type { LevelKey } from "./rows.ts";

import { renamedKeys } from "../../core/permission-registry.ts";
import { policyRowConditionKeys } from "../../core/row-conditions.ts";
import { listPermissions } from "../../index.ts";
import { describeError, exitCodeOfError } from "../core/errors.ts";
import {
  missingColumnText,
  missingPolicyColumns,
  qualifiedTable,
  schemaColumnsOf,
} from "../sql/policy-columns.ts";
import { schemaTables, withSchemaDefaults } from "../sql/schema-tables.ts";
import { schemaWrites } from "../sql/schema-writes.ts";
import { tableNames } from "../sql/tables.ts";
import {
  bindingNotes,
  missingBindings,
  tableBindings,
  unknownTableNotes,
} from "./bindings.ts";
import { explainRls } from "./explain.ts";
import { collectExternalSchemaSql } from "./external-sql.ts";
import { buildContext } from "./generate-context.ts";
import { isPolicyLoadFailure, loadGeneratePolicy } from "./generate-load.ts";
import { generateOptions, isRefusal, splitsPart } from "./generate-options.ts";
import { generateSql } from "./generate-sql.ts";
import { generatedFiles, writeGenerated } from "./generate-write.ts";
import { readTableIndexFacts } from "./index-facts.ts";
import {
  indexKeysFromProject,
  tablesFromProject,
  withoutServedTargets,
} from "./index-scan.ts";
import { pruneIndexTargets } from "./indexes.ts";
import { readOnlyActorKinds } from "./policies.ts";
import { rowConditionCoverage } from "./row-coverage.ts";
import { levelKeys } from "./rows.ts";
import { mergeIndexTargets } from "./rule-indexes.ts";
import { triggerNotes } from "./trigger-notes.ts";

export type GenerateOutcome = {
  readonly code: ExitCode;
  readonly output: string;
  readonly text: string;
  /** The policies `text` creates; set when `write` is false. */
  readonly policies?: readonly CompiledPolicy[];
  /**
   * For Drizzle and Prisma, the SQL written next to `text` for a custom
   * migration.
   */
  readonly migration?: string;
  /**
   * The seeded `role_permissions` rows and the policy's keys; set when `write`
   * is false.
   */
  readonly seeds?: readonly RolePermission[];
  /** The indexes the policies and helpers read through. */
  readonly indexes?: readonly IndexTarget[];
  readonly keys?: {
    readonly permissions: readonly string[];
    readonly rowConditions: readonly string[];
    /** Row conditions a policy expression can show it applies. */
    readonly coverage?: Readonly<Record<string, RowConditionCoverage>>;
    /** Declared `<permission>@<level>` keys of levelled resources. */
    readonly levels: readonly LevelKey[];
    /** Former key to current key (`definePermissions` `renamed`). */
    readonly renamed?: Readonly<Record<string, string>>;
  };
  readonly schema?: string;
  readonly helpersOnly?: boolean;
  /** How the SQL binds to the application's schema; set when `write` is false. */
  readonly explain?: RlsExplain;
  /** Set when `listFiles` is set and `write` is false. */
  readonly files?: readonly {
    readonly path: string;
    readonly contents: string;
  }[];
};

function refused(output: string): GenerateOutcome {
  return { code: 2, output, text: "" };
}

/**
 * The refusal for policy columns the bound table lacks while it has their
 * snake_case form, else the notes for columns it lacks outright.
 */
function columnCheck(
  rowColumns: Parameters<typeof missingPolicyColumns>[0],
  columnsOf: Parameters<typeof missingPolicyColumns>[1],
): { readonly refusal?: string; readonly notes: readonly string[] } {
  const missing = missingPolicyColumns(rowColumns, columnsOf);
  const renamed = missing.filter((item) => item.snake !== undefined);
  if (renamed.length > 0) {
    return {
      refusal: `generate --only rls: ${renamed.map(missingColumnText).join("; ")}`,
      notes: [],
    };
  }
  return { notes: missing.map(missingColumnText) };
}

export async function runRlsGenerate(
  given: RlsGenerateInput,
): Promise<GenerateOutcome> {
  const options = generateOptions(given);
  if (isRefusal(options)) {
    return refused(options.refusal);
  }
  const loaded = await loadGeneratePolicy(given);
  if (isPolicyLoadFailure(loaded)) {
    return loaded;
  }
  const policy = loaded;
  const guardsSchema =
    (given.helpersOnly === true || given.config.rls?.helpersOnly === true) &&
    readOnlyActorKinds(given.config.rls?.readOnlyActors) !== undefined;
  const configWithDefaults = await withSchemaDefaults(
    given.cwd,
    given.config,
    policy,
  );
  const needsExternalSql =
    configWithDefaults.rls?.helpersProfile === "minimal" &&
    given.externalSql === undefined;
  const input = {
    ...given,
    config: configWithDefaults,
    ...(guardsSchema && given.schemaWrites === undefined
      ? { schemaWrites: await schemaWrites(given.cwd) }
      : {}),
    ...(needsExternalSql
      ? {
          externalSql: collectExternalSchemaSql(given.cwd).map(
            (file) => file.text,
          ),
        }
      : {}),
  };
  const built = buildContext(input, policy, options);
  if (isRefusal(built)) {
    return refused(built.refusal);
  }
  const warnings: string[] = [];
  const generated = generateSql(input, policy, options, built, warnings);
  if (isRefusal(generated)) {
    return refused(generated.refusal);
  }
  const { ctx } = built;
  const { text, migration, migrationRel, helpersOnly } = generated;
  let indexes = generated.indexes;
  const bindings = tableBindings(
    generated.compiled.rowColumns.map((item) => item.resource),
    tableNames(input.config.rls?.tables),
    helpersOnly,
  );
  if (input.config.rls?.tables === undefined) {
    warnings.push(...bindingNotes(bindings, input.db !== undefined));
  }
  warnings.push(...triggerNotes(text));
  if (ctx.seeds === "function") {
    warnings.push(`run select ${built.schema}.seed(); after each deploy`);
  }
  if (helpersOnly) {
    // Hand-written policies lead with a tenant column the helpers fill; the
    // array form needs an index on it (docs/cli/rls, PD147).
    const { projectPolicySources, tenantIndexTargets } =
      await import("../doctor/policy-rules.ts");
    indexes = mergeIndexTargets(
      indexes,
      await tenantIndexTargets(
        projectPolicySources(input.cwd, input.config),
        built.schema,
      ),
    );
  }
  const rowColumns = helpersOnly ? [] : generated.compiled.rowColumns;
  if (input.db === undefined) {
    const columns = columnCheck(
      rowColumns,
      schemaColumnsOf(await schemaTables(input.cwd)),
    );
    if (columns.refusal !== undefined) {
      return refused(columns.refusal);
    }
    warnings.push(...columns.notes);
    indexes = withoutServedTargets(
      indexes,
      await indexKeysFromProject(input.cwd),
    );
    warnings.push(
      ...unknownTableNotes(bindings, await tablesFromProject(input.cwd)),
    );
  }
  if (input.db !== undefined) {
    try {
      const facts = await readTableIndexFacts(
        input.db,
        [
          ...new Set([
            ...indexes.map((target) => target.table),
            ...bindings.map((binding) => binding.table),
          ]),
        ],
        input.connect,
      );
      const missing = missingBindings(bindings, facts.columns);
      if (missing.length > 0) {
        return refused(
          `generate --only rls: ${missing.map((binding) => `resource ${binding.resource} is bound to ${binding.table}, which the database does not have`).join("; ")}; name the table in rls.tables, or set rls.tables.<resource>: false for a resource with no table`,
        );
      }
      const found = new Map(
        Object.entries(facts.columns).map(([table, names]) => [
          qualifiedTable(table),
          new Set(names),
        ]),
      );
      const columns = columnCheck(rowColumns, (table) =>
        found.get(qualifiedTable(table)),
      );
      if (columns.refusal !== undefined) {
        return refused(columns.refusal);
      }
      warnings.push(...columns.notes);
      const pruned = pruneIndexTargets(indexes, facts);
      indexes = pruned.targets;
      warnings.push(...pruned.warnings);
    } catch (cause) {
      return {
        code: exitCodeOfError(cause),
        output: describeError(cause),
        text: "",
      };
    }
  }
  if (
    input.split !== undefined &&
    !splitsPart(input.split, "policies") &&
    !helpersOnly
  ) {
    warnings.push(
      `skipped policies: rls.split has no policies part, so no table policy is written${generated.followPolicies.length === 0 ? "" : "; the rls.tables.<resource>.follows policies are still written to the follows part"}`,
    );
  }
  if (!splitsPart(input.split, "indexes")) {
    for (const target of indexes) {
      warnings.push(
        `index suggestion: create index on ${target.table} (${target.columns.join(", ")}), or add indexes to rls.split`,
      );
    }
  }
  const extras = migration === "" ? {} : { migration };
  const listed =
    input.write === false && input.listFiles === true
      ? generatedFiles({
          input,
          outRel: generated.outRel,
          text,
          helpersOnly,
          parts: () => generated.parts(indexes),
          scopes: ctx.scopes,
          schema: built.schema,
          migration,
          migrationRel,
          backfill: generated.backfill,
        })
      : undefined;
  if (typeof listed === "string") {
    return refused(listed);
  }
  if (input.write === false) {
    return {
      code: 0,
      output: warnings.join("\n"),
      text,
      policies: generated.policies,
      seeds: generated.compiled.rolePermissions,
      indexes,
      keys: {
        permissions: listPermissions(policy.vocabulary.permissions).map(
          (leaf) => leaf.key,
        ),
        rowConditions: [...policyRowConditionKeys(policy)],
        coverage: rowConditionCoverage(policy),
        levels: levelKeys(policy),
        renamed: Object.fromEntries(renamedKeys(policy.vocabulary.permissions)),
      },
      schema: built.schema,
      helpersOnly,
      explain: explainRls({
        config: input.config,
        ctx,
        schema: built.schema,
        authorize: built.authorize,
        generated,
        text,
      }),
      ...(listed === undefined
        ? {}
        : {
            files: listed.map((file) => ({
              path: file.rel,
              contents: file.text,
            })),
          }),
      ...extras,
    };
  }
  return writeGenerated({
    input,
    outRel: generated.outRel,
    text,
    helpersOnly,
    parts: () => generated.parts(indexes),
    scopes: ctx.scopes,
    schema: built.schema,
    migration,
    migrationRel,
    backfill: generated.backfill,
    warnings,
    extras,
  });
}
