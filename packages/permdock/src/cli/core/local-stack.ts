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
 * The variables that select the Supabase CLI's stack backend. Supabase CLI
 * 3.5.0 reads `SUPABASE_EXPERIMENTAL_STACK`; 3.6.0 deprecates it for
 * `SUPABASE_EXPERIMENTAL_STACK_ENABLED` and prints a warning on stderr for the
 * old name, which `localDbUrl` does not read. Drop the old name when the
 * Supabase CLI floor is 3.6.0.
 */
const STACK_ENV: Readonly<Record<string, string>> = {
  SUPABASE_EXPERIMENTAL_STACK: "1",
  SUPABASE_EXPERIMENTAL_STACK_ENABLED: "1",
};

function callerChoseBackend(
  env: Readonly<Record<string, string | undefined>>,
): boolean {
  return Object.keys(STACK_ENV).some((name) => {
    const value = env[name];
    return value !== undefined && value !== "";
  });
}

/**
 * Whether the project config turns the stack backend on in either shape:
 * `[experimental] stack = true` (3.5.0) or `[experimental.stack] enabled =
 * true` (3.6.0).
 */
async function configChoosesStack(cwd: string): Promise<boolean> {
  // Loaded here: every command imports this module, few pass --local.
  const { supabaseConfig } = await import("../supabase-config.ts");
  return supabaseConfig(cwd).stack === true;
}

type Status = { readonly url?: string; readonly message?: string };

function readStatus(stdout: string): Status {
  const status: unknown = JSON.parse(stdout);
  const url = field(field(status, "env"), "DB_URL");
  if (typeof url === "string" && url !== "") {
    return { url };
  }
  const message = field(field(status, "error"), "message");
  return typeof message === "string" ? { message } : {};
}

/**
 * `DB_URL` of the local Supabase stack, from `supabase status --output-format
 * json` in `cwd`, so each git worktree's stack is found without assumed ports.
 * The stack backend variables are set when the project config selects that
 * backend; otherwise a status that finds no stack is asked again with them,
 * because a stack started with `SUPABASE_EXPERIMENTAL_STACK=1` alone is
 * invisible to a status run without it. A variable the caller set is left
 * alone.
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
  const run = options.run ?? runSupabase;
  const chosen = callerChoseBackend(options.env ?? process.env);
  const stackFirst = !chosen && (await configChoosesStack(cwd));
  const attempts: Readonly<Record<string, string>>[] = chosen
    ? [{}]
    : stackFirst
      ? [STACK_ENV]
      : [{}, STACK_ENV];
  let status: Status = {};
  for (const env of attempts) {
    try {
      status = readStatus(await run(args, cwd, env));
    } catch (error) {
      throw new CliError(
        "usage",
        `PermDock CLI: --local runs supabase ${args.join(" ")}, which failed: ${error instanceof Error ? error.message : String(error)}. Install the Supabase CLI 3.2.0 or later in the project.`,
        { code: "invalid_value", extensions: { flag: "--local" } },
      );
    }
    if (status.url !== undefined) {
      return status.url;
    }
  }
  throw new CliError(
    "usage",
    `PermDock CLI: --local found no running stack${status.message === undefined ? "" : ` (${status.message})`}. Start it with supabase start.`,
    { code: "invalid_value", extensions: { flag: "--local" } },
  );
}
