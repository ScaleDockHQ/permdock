import type { ProjectContext } from "../context.ts";
import type { PluginInputs } from "../plugin.ts";

import { collectExternalSqlInDir } from "../../rls/external-sql-scan.ts";

/** `inputs` plus `supabase/migrations`, whose files join the cache key. */
export function withMigrations(inputs: PluginInputs): PluginInputs {
  return { ...inputs, files: [...inputs.files, "supabase/migrations"] };
}

/**
 * Hand-written schema SQL inputs for plugins (`rls`, `supabase`) that also emit
 * generated SQL under `ctx.schemaDir`. Excluding PermDock's generated headers
 * keeps warm reruns cache-hitting while edits to user-authored SQL invalidate.
 */
export function externalSchemaInputs(
  ctx: ProjectContext,
  options: unknown,
): PluginInputs {
  if (ctx.schemaDir === undefined) {
    return { files: [], options };
  }
  const external = collectExternalSqlInDir(ctx.cwd, ctx.schemaDir);
  return { files: external.map((file) => file.path), options };
}
