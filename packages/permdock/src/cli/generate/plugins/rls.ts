import type { PermDockPlugin } from "../plugin.ts";
import type { RlsPluginOptions } from "./rls-options.ts";

import { withRlsOutputs } from "../plugin-outputs.ts";
import { definePlugin } from "../plugin.ts";
import { externalSchemaInputs, withMigrations } from "./migration-inputs.ts";
import { pluginVersion } from "./version.ts";

export type { RlsPluginOptions } from "./rls-options.ts";

/**
 * The RLS plugin. The factory records options; the SQL generator loads on emit,
 * so importing `rls` does not load it.
 */
export function rls(options: RlsPluginOptions = {}): PermDockPlugin {
  const out = options.out ?? "permdock.sql";
  return definePlugin({
    name: "rls",
    version: pluginVersion(),
    conflicts: ["supabase"],
    // The migrations decide the seeds migration: its delta, and whether the
    // table it fills exists yet.
    inputs: (ctx) => withMigrations(externalSchemaInputs(ctx, options)),
    plan: () => [{ id: "sql", out }],
    config: (config) => withRlsOutputs(config, options),
    emit: async (task, _model, source) => {
      // Lazy: generate.ts pulls the SQL compiler, which importing rls() must not.
      const { filesForRls } = await import("./rls-files.ts");
      return filesForRls(task, options, source);
    },
  });
}
