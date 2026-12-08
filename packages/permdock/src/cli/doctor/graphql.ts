import { join } from "node:path";

import type { DoctorFiles, DoctorFinding } from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";

import { isRecord } from "../../core/compact.ts";
import { nodeFiles } from "../shared/doctor-files.ts";
import { supabaseConfig, supabaseConfigName } from "../supabase-config.ts";
import { API_SCHEMAS } from "./sql.ts";

/** The plugins that write PermDock's policies or hook into a Supabase project. */
const POLICY_PLUGINS = new Set(["rls", "supabase", "supabaseHook"]);

function writesPolicies(config: PermDockConfig): boolean {
  return (
    config.rls !== undefined ||
    (config.plugins ?? []).some(
      (plugin) =>
        isRecord(plugin) &&
        typeof plugin["name"] === "string" &&
        POLICY_PLUGINS.has(plugin["name"]),
    )
  );
}

/**
 * PD158: the Supabase config exposes `graphql_public` (named in `[api]
 * schemas`, or by the default when `schemas` is unset) in a project with
 * PermDock policies. pg_graphql counts every row a policy admits for each
 * collection, so a GraphQL read costs many times the same read over REST.
 */
export function pd158(
  cwd: string,
  config: PermDockConfig,
  files: DoctorFiles = nodeFiles,
): readonly DoctorFinding[] {
  const name = supabaseConfigName(cwd);
  if (!writesPolicies(config) || !files.exists(join(cwd, name))) {
    return [];
  }
  const listed = supabaseConfig(cwd).apiSchemas;
  if (!(listed ?? API_SCHEMAS).includes("graphql_public")) {
    return [];
  }
  return [
    {
      code: "PD158",
      severity: "warning",
      message: `${name} exposes graphql_public through the Data API${listed === undefined ? " (the default when api.schemas is unset)" : ""}, so pg_graphql serves the tables PermDock's policies guard, and every GraphQL collection read counts every row the policy admits`,
      fix: `set api.schemas in ${name} to the schemas the app reads over REST, without graphql_public (such as ["public"]), and serve reads over REST or the app's own pool`,
    },
  ];
}
