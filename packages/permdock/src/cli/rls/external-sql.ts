import { existsSync } from "node:fs";
import { join } from "node:path";

import type { ExternalSqlFile } from "./external-sql-scan.ts";

import { readSupabaseConfig } from "../supabase-config.ts";
import { supabaseDir } from "../supabase-dir.ts";
import { collectExternalSqlInDir } from "./external-sql-scan.ts";

function resolveSchemaDir(
  cwd: string,
  explicitDir?: string,
): string | undefined {
  if (explicitDir !== undefined) {
    return existsSync(join(cwd, explicitDir)) ? explicitDir : undefined;
  }
  const read = readSupabaseConfig(cwd);
  const configured =
    read?.ok === true ? read.config.pgDelta?.schemaDir : undefined;
  if (configured !== undefined) {
    return existsSync(join(cwd, configured)) ? configured : undefined;
  }
  const fallback = `${supabaseDir(cwd)}/schemas`;
  return existsSync(join(cwd, fallback)) ? fallback : undefined;
}

/**
 * Collects hand-written `.sql` files under the project's schema directory,
 * excluding PermDock's own generated SQL files so minimal-helper retention and
 * generate-cache invalidation track only user-authored schema SQL.
 */
export function collectExternalSchemaSql(
  cwd: string,
  schemaDir?: string,
): readonly ExternalSqlFile[] {
  const resolved = resolveSchemaDir(cwd, schemaDir);
  if (resolved === undefined) {
    return [];
  }
  return collectExternalSqlInDir(cwd, resolved);
}
