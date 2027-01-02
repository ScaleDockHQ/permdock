import { execFileSync, spawnSync } from "node:child_process";
import path from "node:path";
import { z } from "zod";

const Status = z.object({
  env: z.object({
    API_URL: z.string().min(1),
    DB_URL: z.string().min(1),
    PUBLISHABLE_KEY: z.string().min(1),
    SECRET_KEY: z.string().min(1),
  }),
});

const cwd = path.join(import.meta.dirname, "..");

/** The running local stack, from `supabase status`. Nothing is printed. */
export function stackStatus(): z.infer<typeof Status>["env"] {
  const out = execFileSync(
    path.join(cwd, "node_modules/.bin/supabase"),
    ["status", "--output-format", "json"],
    { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
  );
  return Status.parse(JSON.parse(out)).env;
}

/** What the browser bundle reads: the URL and the publishable key. */
export function browserEnv(): NodeJS.ProcessEnv {
  const stack = stackStatus();
  return {
    ...process.env,
    VITE_SUPABASE_URL: stack.API_URL,
    VITE_SUPABASE_PUBLISHABLE_KEY: stack.PUBLISHABLE_KEY,
    SUPABASE_DB_URL: stack.DB_URL,
  };
}

// `node scripts/stack.ts <bin> <args>` runs a local binary against the stack.
if (import.meta.filename === path.resolve(process.argv[1] ?? "")) {
  const [bin = "", ...args] = process.argv.slice(2);
  const run = spawnSync(path.join(cwd, "node_modules/.bin", bin), args, {
    cwd,
    env: browserEnv(),
    stdio: "inherit",
  });
  process.exitCode = run.status ?? 1;
}
