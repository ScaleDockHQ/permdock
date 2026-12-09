import type { Project } from "../project/project.ts";
import type { DoctorFinding } from "../shared/doctor-types.ts";

import { scopeList } from "../../core/scopes.ts";
import { withSchemaDefaults } from "../sql/schema-tables.ts";
import {
  hookOut,
  supabaseHookManifest,
} from "../supabase-hook/supabase-hook.ts";
import { pd039 } from "../supabase-setup.ts";

/** PD039 over the hook manifest the project's config and policy would write. */
export async function supabaseSetup(
  input: Project,
): Promise<readonly DoctorFinding[]> {
  const policy = await input.policy();
  if (policy === undefined) {
    return [];
  }
  let manifest;
  try {
    manifest = supabaseHookManifest(
      scopeList(policy.scopes),
      await withSchemaDefaults(
        input.cwd,
        input.config,
        policy,
        input.schemaTables(),
      ),
      { out: hookOut(input.cwd, input.config) },
      policy,
    );
  } catch {
    return [];
  }
  return pd039({ cwd: input.cwd, config: input.config, manifest });
}
