import type { PluginInputs } from "../plugin.ts";

/** `inputs` plus `supabase/migrations`, whose files join the cache key. */
export function withMigrations(inputs: PluginInputs): PluginInputs {
  return { ...inputs, files: [...inputs.files, "supabase/migrations"] };
}
