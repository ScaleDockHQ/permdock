import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";

import type { EmittedFile, EmitSource, PluginTask } from "../plugin.ts";
import type { RlsPluginOptions } from "./rls.ts";

import { isSeeds } from "../../../core/seeds.ts";
import { dateAt } from "../../../core/time.ts";
import { CliError } from "../../core/errors.ts";
import { seedDeltaNote, seedsMigration } from "../../core/output-files.ts";
import {
  DEFAULTS_MARKER,
  FIXTURES_PATH,
  defaultsSeedSql,
  fixturesPresent,
  fixturesSeedSql,
} from "../../rls/emit/seed-sql.ts";
import { runRlsGenerate } from "../../rls/generate.ts";
import { SEEDS_MARKER } from "../../sql/markers.ts";
import { noted, quietIo } from "../plugin.ts";
import { applyRlsPlugin } from "./rls-options.ts";

/**
 * The SQL `rls()` would write, without writing it. The pipeline writes the
 * files.
 */
export async function filesForRls(
  task: PluginTask,
  options: RlsPluginOptions,
  source: EmitSource | undefined,
): Promise<readonly EmittedFile[]> {
  if (source === undefined) {
    return [];
  }
  const applied = applyRlsPlugin(source.config.rls, options);
  const outcome = await runRlsGenerate({
    cwd: source.cwd,
    config: { ...source.config, rls: applied.config },
    target: applied.target,
    dialect: applied.dialect ?? "supabase",
    // Split without an out uses the schema layout. A single file uses the task path.
    ...(applied.out !== undefined || applied.split === undefined
      ? { out: applied.out ?? task.out }
      : {}),
    rbac: applied.rbac,
    check: false,
    skipClosures: false,
    inlineFunctions: applied.config.inlineFunctions === true,
    force: applied.config.force === true,
    policyPerRole: applied.config.policyPerRole === true,
    customRoles: applied.config.customRoles === true,
    capabilities: applied.config.capabilities === true,
    helpersOnly: applied.config.helpersOnly === true,
    shims: applied.config.shims === true,
    revokeColumns: applied.config.revokeColumns === true,
    write: false,
    listFiles: true,
    io: quietIo,
    ...(applied.split === undefined ? {} : { split: applied.split }),
    ...(applied.schemas === undefined ? {} : { schemas: applied.schemas }),
    ...(applied.seedsOut === undefined ? {} : { seedsOut: applied.seedsOut }),
    ...(applied.backfillOut === undefined
      ? {}
      : { backfillOut: applied.backfillOut }),
    ...(applied.noSeeds ? { noSeeds: true } : {}),
    ...(applied.grantsOut === undefined
      ? {}
      : { grantsOut: applied.grantsOut }),
    ...(applied.config.fields === undefined
      ? {}
      : { fields: applied.config.fields }),
    ...(applied.config.gucPrefix === undefined
      ? {}
      : { gucPrefix: applied.config.gucPrefix }),
    ...(applied.config.policyName === undefined
      ? {}
      : { policyName: applied.config.policyName }),
    ...(applied.tenantType === undefined
      ? {}
      : { tenantType: applied.tenantType }),
    ...(source.db === undefined ? {} : { db: source.db }),
  });
  if (outcome.code !== 0) {
    throw new CliError(
      outcome.code === 2 ? "usage" : "failed",
      outcome.output,
      { code: outcome.code === 2 ? "config_invalid" : "check_failed" },
    );
  }
  const notes = outcome.output === "" ? [] : outcome.output.split("\n");
  const files: EmittedFile[] = withoutEarlySeeds(
    source.cwd,
    outcome.files ?? [
      { path: applied.out ?? task.out, contents: outcome.text },
    ],
    applied.config.schema ?? "permdock",
    notes,
  );
  const seeds = source.config.seeds;
  if (!isSeeds(seeds)) {
    return noted(files, notes);
  }
  const schema = applied.config.schema ?? "permdock";
  const mode = applied.config.seeds;
  if (
    !applied.noSeeds &&
    mode !== "function" &&
    mode !== "view" &&
    seeds.defaults.roles.length > 0
  ) {
    const text = defaultsSeedSql(seeds, schema);
    const planned = seedsMigration(
      source.cwd,
      "supabase/migrations",
      DEFAULTS_MARKER,
      text,
      dateAt(),
      "defaults",
    );
    if (!planned.current) {
      files.push({ path: planned.rel, contents: text });
      if (planned.delta !== undefined) {
        notes.push(seedDeltaNote(planned.delta));
      }
    }
  }
  if (fixturesPresent(seeds)) {
    files.push({ path: FIXTURES_PATH, contents: fixturesSeedSql(seeds) });
  }
  return noted(files, notes);
}

/**
 * The first seeds migration, left out while no migration in its directory
 * creates `<schema>.role_permissions`. On a fresh project the schema migration
 * comes from `supabase db schema declarative sync` (or `db diff`) after
 * `generate`, so a seeds migration written now would sort before it and fail
 * with "relation does not exist". The note says to sync and run generate
 * again.
 */
function withoutEarlySeeds(
  cwd: string,
  files: readonly EmittedFile[],
  schema: string,
  notes: string[],
): EmittedFile[] {
  const kept: EmittedFile[] = [];
  for (const file of files) {
    const dir = resolve(cwd, dirname(file.path));
    if (
      !file.contents.startsWith(SEEDS_MARKER) ||
      basename(dirname(file.path)) !== "migrations" ||
      existsSync(resolve(cwd, file.path)) ||
      createsRolePermissions(dir, schema) ||
      files.some(
        (other) =>
          dirname(other.path) === dirname(file.path) &&
          other.path < file.path &&
          rolePermissionsTable(schema).test(other.contents),
      )
    ) {
      kept.push(file);
      continue;
    }
    notes.push(
      `seeds: no migration in ${dirname(file.path)} creates ${schema}.role_permissions yet; run supabase db schema declarative sync (or supabase db diff), then permdock generate again to write the seeds migration after it`,
    );
  }
  return kept;
}

function rolePermissionsTable(schema: string): RegExp {
  return new RegExp(
    String.raw`create\s+table\s+(?:if\s+not\s+exists\s+)?"?${schema}"?\."?role_permissions"?`,
    "iu",
  );
}

function createsRolePermissions(dir: string, schema: string): boolean {
  if (!existsSync(dir)) {
    return false;
  }
  const table = rolePermissionsTable(schema);
  return readdirSync(dir)
    .filter((name) => name.endsWith(".sql"))
    .some((name) => table.test(readFileSync(resolve(dir, name), "utf8")));
}
