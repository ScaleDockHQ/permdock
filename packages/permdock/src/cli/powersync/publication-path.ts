import { existsSync } from "node:fs";
import { join, resolve } from "node:path";

import type { StagedFiles } from "../generate/plugin.ts";
import type { PermDockConfig } from "../types.ts";

import { sqlFiles } from "../files.ts";
import { readTextWithStaged } from "../generate/staged.ts";
import { parseSqlLenient } from "../sql/ast.ts";
import { resolveSchemas } from "../supabase-schemas.ts";

/**
 * Whether a schema file creates the `powersync` publication without `for all
 * tables`. pg-delta loads the schema directory into a shadow, so an `alter
 * publication` there needs the publication in the same directory, and Postgres
 * rejects `add table` on a `for all tables` publication.
 */
async function declaresPublication(
  cwd: string,
  schemaDir: string,
  staged?: StagedFiles,
): Promise<boolean> {
  const normalizedRoot = schemaDir.replaceAll("\\", "/").replace(/\/$/u, "");
  const files = new Set(sqlFiles(cwd, [schemaDir]));
  if (staged !== undefined) {
    for (const key of staged.keys()) {
      if (key.endsWith(".sql") && key.startsWith(`${normalizedRoot}/`)) {
        files.add(resolve(cwd, key));
      }
    }
  }
  for (const file of files) {
    const text = readTextWithStaged(cwd, file, staged);
    if (text === undefined) {
      continue;
    }
    for (const statement of await parseSqlLenient(text)) {
      if (
        statement.kind === "CreatePublicationStmt" &&
        statement.node["pubname"] === "powersync"
      ) {
        return statement.node["for_all_tables"] !== true;
      }
    }
  }
  return false;
}

/**
 * Where the publication statement goes: a schema file under pg-delta, which
 * diffs publication membership. Undefined when no schema file declares the
 * publication or the project uses another workflow, and the YAML comment
 * stays.
 */
export async function publicationPath(
  cwd: string,
  config: PermDockConfig,
  staged?: StagedFiles,
): Promise<string | undefined> {
  const schemas = resolveSchemas(cwd, config);
  if (schemas.mode !== "pg-delta") {
    return undefined;
  }
  const normalizedRoot = schemas.schemaDir
    .replaceAll("\\", "/")
    .replace(/\/$/u, "");
  const hasStagedSchema =
    staged !== undefined &&
    [...staged.keys()].some(
      (key) => key.endsWith(".sql") && key.startsWith(`${normalizedRoot}/`),
    );
  if (
    (!existsSync(join(cwd, schemas.schemaDir)) && !hasStagedSchema) ||
    !(await declaresPublication(cwd, schemas.schemaDir, staged))
  ) {
    return undefined;
  }
  return `${schemas.schemaDir.replace(/\/$/u, "")}/permdock/powersync_publication.sql`;
}
