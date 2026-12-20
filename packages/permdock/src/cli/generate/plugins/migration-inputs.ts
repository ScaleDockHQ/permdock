import type { ProjectContext } from "../context.ts";
import type { PluginInputs } from "../plugin.ts";

import { filterExternalSqlPaths } from "../../rls/external-sql-scan.ts";

function isMinimalProfile(ctx: ProjectContext, options: unknown): boolean {
  if (ctx.config?.rls?.helpersProfile === "minimal") {
    return true;
  }
  if (
    typeof options === "object" &&
    options !== null &&
    "helpersProfile" in options &&
    options.helpersProfile === "minimal"
  ) {
    return true;
  }
  return false;
}

/** `inputs` plus `supabase/migrations`, whose files join the cache key. */
export function withMigrations(inputs: PluginInputs): PluginInputs {
  return { ...inputs, files: [...inputs.files, "supabase/migrations"] };
}

/**
 * Hand-written schema SQL inputs for plugins (`rls`, `supabase`) when minimal
 * helper selection is enabled. Reuses `ctx.schemaFiles` and reads only header
 * bytes so non-minimal projects skip scanning schema SQL and warm reruns stay
 * fast while edits to user-authored SQL invalidate.
 */
export function externalSchemaInputs(
  ctx: ProjectContext,
  options: unknown,
): PluginInputs {
  if (ctx.schemaDir === undefined || !isMinimalProfile(ctx, options)) {
    return { files: [], options };
  }
  return { files: filterExternalSqlPaths(ctx.cwd, ctx.schemaFiles), options };
}
