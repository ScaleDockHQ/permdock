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

/** The oldest Supabase CLI PermDock supports (doctor PD136). */
export const SUPABASE_CLI_FLOOR = "3.6.0";

/** The variable that selects the Supabase CLI's stack backend. */
const STACK_VARIABLE = "SUPABASE_EXPERIMENTAL_STACK_ENABLED";

type Status = { readonly url?: string; readonly message?: string };

function parseJsonAfterProgress(stdout: string): unknown {
  const trimmed = stdout.trim();
  const start = trimmed.indexOf("{");
  const end = trimmed.lastIndexOf("}");
  if (start === -1 || end === -1 || end < start) {
    return JSON.parse(stdout);
  }
  return JSON.parse(trimmed.slice(start, end + 1));
}

function readStatus(stdout: string): Status {
  const status: unknown = parseJsonAfterProgress(stdout);
  const flatUrl = field(status, "DB_URL");
  if (typeof flatUrl === "string" && flatUrl !== "") {
    return { url: flatUrl };
  }
  const nestedUrl = field(field(status, "env"), "DB_URL");
  if (typeof nestedUrl === "string" && nestedUrl !== "") {
    return { url: nestedUrl };
  }
  const message = field(field(status, "error"), "message");
  return typeof message === "string" ? { message } : {};
}

/**
 * `DB_URL` of the local Supabase stack, from `supabase status --env
 * --output-format json` in `cwd`, so each git worktree's stack is found without
 * assumed ports. The Supabase CLI reads `[experimental.stack] enabled` from the
 * project config itself. A status that finds no stack is asked again with
 * `SUPABASE_EXPERIMENTAL_STACK_ENABLED=1`, because a stack started with that
 * variable alone is invisible to a status run without it. A value the caller
 * set is left alone.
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
    "--env",
    "--output-format",
    "json",
    ...(options.stack === undefined ? [] : ["--stack", options.stack]),
  ];
  const run = options.run ?? runSupabase;
  const chosen = (options.env ?? process.env)[STACK_VARIABLE] ?? "";
  const attempts: Readonly<Record<string, string>>[] =
    chosen === "" ? [{}, { [STACK_VARIABLE]: "1" }] : [{}];
  let status: Status = {};
  for (const env of attempts) {
    try {
      status = readStatus(await run(args, cwd, env));
    } catch (error) {
      throw new CliError(
        "usage",
        `PermDock CLI: --local runs supabase ${args.join(" ")}, which failed: ${error instanceof Error ? error.message : String(error)}. Install the Supabase CLI ${SUPABASE_CLI_FLOOR} or later in the project.`,
        { code: "invalid_value", extensions: { flag: "--local" } },
      );
    }
    if (status.url !== undefined) {
      return status.url;
    }
  }
  throw new CliError(
    "usage",
    `PermDock CLI: --local found no running stack${status.message === undefined ? "" : ` (${status.message})`}. Start it with supabase start, on Supabase CLI ${SUPABASE_CLI_FLOOR} or later.`,
    { code: "invalid_value", extensions: { flag: "--local" } },
  );
}
