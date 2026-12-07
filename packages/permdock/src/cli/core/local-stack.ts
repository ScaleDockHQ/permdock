import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";

import { CliError } from "./errors.ts";

/**
 * Runs `supabase` with `args` in `cwd` and answers its stdout. `env` is added
 * to the process environment.
 */
export type SupabaseRunner = (
  args: readonly string[],
  cwd: string,
  env?: Readonly<Record<string, string>>,
) => Promise<string>;

/**
 * The nearest `node_modules/.bin/supabase` above `cwd`, else `supabase` on
 * `PATH`.
 */
function supabaseBin(cwd: string): string {
  let dir = cwd;
  for (;;) {
    const bin = join(dir, "node_modules", ".bin", "supabase");
    if (existsSync(bin)) {
      return bin;
    }
    const parent = dirname(dir);
    if (parent === dir) {
      return "supabase";
    }
    dir = parent;
  }
}

/** The project's own `supabase` binary first, then the one on `PATH`. */
const runSupabase: SupabaseRunner = (args, cwd, env = {}) =>
  new Promise((resolve, reject) => {
    execFile(
      supabaseBin(cwd),
      [...args],
      { cwd, encoding: "utf8", env: { ...process.env, ...env } },
      (error, stdout) => {
        // `supabase status --output-format json` exits 1 with an error
        // document on stdout when no stack runs.
        if (error !== null && stdout === "") {
          reject(new Error(error.message, { cause: error }));
          return;
        }
        resolve(stdout);
      },
    );
  });

function field(value: unknown, key: string): unknown {
  if (typeof value !== "object" || value === null || !(key in value)) {
    return undefined;
  }
  // SAFETY: `key in value` holds on a non-null object.
  return (value as Record<string, unknown>)[key];
}

/**
 * `SUPABASE_EXPERIMENTAL_STACK=1` when the project config turns the stack
 * backend on in either shape and the variable is unset. Supabase CLI 3.5.0
 * reads only `[experimental] stack = true`, and later releases deprecate it for
 * `[experimental.stack] enabled = true`; the variable selects the backend in
 * both, so `supabase status` looks for the stack the project starts.
 */
async function stackEnv(
  cwd: string,
  env: Readonly<Record<string, string | undefined>>,
): Promise<Readonly<Record<string, string>>> {
  const set = env["SUPABASE_EXPERIMENTAL_STACK"];
  if (set !== undefined && set !== "") {
    return {};
  }
  // Loaded here: every command imports this module, few pass --local.
  const { supabaseConfig } = await import("../supabase-config.ts");
  return supabaseConfig(cwd).stack === true
    ? { SUPABASE_EXPERIMENTAL_STACK: "1" }
    : {};
}

/**
 * `DB_URL` of the local Supabase stack, from `supabase status --output-format
 * json` in `cwd`, so each git worktree's stack is found without assumed ports.
 */
export async function localDbUrl(
  cwd: string,
  options: {
    readonly stack?: string;
    readonly run?: SupabaseRunner;
    readonly env?: Readonly<Record<string, string | undefined>>;
  } = {},
): Promise<string> {
  const args = [
    "status",
    "--output-format",
    "json",
    ...(options.stack === undefined ? [] : ["--stack", options.stack]),
  ];
  let status: unknown;
  try {
    status = JSON.parse(
      await (options.run ?? runSupabase)(
        args,
        cwd,
        await stackEnv(cwd, options.env ?? process.env),
      ),
    );
  } catch (error) {
    throw new CliError(
      "usage",
      `PermDock CLI: --local runs supabase ${args.join(" ")}, which failed: ${error instanceof Error ? error.message : String(error)}. Install the Supabase CLI 3.2.0 or later in the project.`,
      { code: "invalid_value", extensions: { flag: "--local" } },
    );
  }
  const url = field(field(status, "env"), "DB_URL");
  if (typeof url === "string" && url !== "") {
    return url;
  }
  const message = field(field(status, "error"), "message");
  throw new CliError(
    "usage",
    `PermDock CLI: --local found no running stack${typeof message === "string" ? ` (${message})` : ""}. Start it with supabase start.`,
    { code: "invalid_value", extensions: { flag: "--local" } },
  );
}
