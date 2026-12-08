import type { DoctorFinding, DoctorSource } from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";

import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import { rel } from "../files.ts";
import { supabaseConfig } from "../supabase-config.ts";
import { API_SCHEMAS } from "./sql.ts";

const SUPABASE_IMPORT =
  /import\s*\{(?<names>[^}]*)\}\s*from\s*["']permdock\/supabase["']/u;

/**
 * A file that reads through PostgREST: `postgrestSources`, or `definePermDock`
 * with a `client`.
 */
function readsThroughPostgrest(text: string): boolean {
  const names = SUPABASE_IMPORT.exec(text)?.groups?.["names"];
  if (names === undefined) {
    return false;
  }
  if (/\bpostgrestSources\b/u.test(names)) {
    return /\bpostgrestSources\s*\(/u.test(text);
  }
  return (
    /\bdefinePermDock\b/u.test(names) &&
    /\bdefinePermDock\s*\(/u.test(text) &&
    /\bclient\s*:/u.test(text)
  );
}

/** Whether the call passes its own `api` or `schema` option. */
function passesApi(text: string): boolean {
  return /\bapi\s*[:,}]/u.test(text);
}

function passesSchema(text: string): boolean {
  const outsideApi = text.replaceAll(/\bapi\s*:\s*\{[^}]*\}/gu, "");
  return /\bschema\s*:\s*["'`]/u.test(outsideApi);
}

/**
 * PD159: a server reads `subject_for`, `authz_version_for` and `members_of`
 * through PostgREST from a schema PostgREST cannot reach. Without
 * `supabase.hook.api` the functions live in `permdock`, which Supabase keeps
 * out of `[api] schemas`, so every read answers "Invalid schema" and the
 * instance keeps what the token says. With `supabase.hook.api` the wrappers
 * exist, but a call that does not pass the same `api` still reads `permdock`.
 */
export function pd159(
  cwd: string,
  config: PermDockConfig,
  sources: readonly DoctorSource[],
): readonly DoctorFinding[] {
  const user = sources.find((source) => readsThroughPostgrest(source.text));
  if (user === undefined || passesSchema(user.text)) {
    return [];
  }
  const api = config.supabase?.hook?.api;
  const file = rel(cwd, user.file);
  if (passesApi(user.text)) {
    return api === undefined
      ? [
          {
            code: "PD159",
            severity: "warning",
            message: `${file} passes api to the PostgREST sources, but permdock.config sets no supabase.hook.api, so the hook file has no wrappers to call`,
            fix: "set supabase.hook.api in permdock.config to the same value, run permdock generate and apply the migration",
          },
        ]
      : [];
  }
  const schema = PERMDOCK_SCHEMA;
  const exposed = supabaseConfig(cwd).apiSchemas ?? API_SCHEMAS;
  if (exposed.includes(schema)) {
    return [];
  }
  return [
    {
      code: "PD159",
      severity: "warning",
      message:
        api === undefined
          ? `${file} reads ${schema}.subject_for through PostgREST, which does not expose the ${schema} schema, so every read fails and the instance keeps what the token says`
          : `${file} reads ${schema}.subject_for through PostgREST without the api option, so it skips the supabase.hook.api wrappers and every read fails`,
      fix:
        api === undefined
          ? "set supabase.hook.api in permdock.config (for example { schema: 'public' }), run permdock generate, apply the migration, and pass the same api to postgrestSources or definePermDock; keep the permdock schema out of [api] schemas"
          : "pass api: { schema, prefix } from supabase.hook.api to postgrestSources or definePermDock",
    },
  ];
}
