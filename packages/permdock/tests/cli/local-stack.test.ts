import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { localDbUrl } from "../../src/cli/core/local-stack.ts";
import { supabaseConfig } from "../../src/cli/supabase-config.ts";

const URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
const BOTH = {
  SUPABASE_EXPERIMENTAL_STACK: "1",
  SUPABASE_EXPERIMENTAL_STACK_ENABLED: "1",
};

describe(localDbUrl, () => {
  it("reads DB_URL from supabase status --output-format json, with the named stack", async () => {
    const calls: (readonly string[])[] = [];
    const url = await localDbUrl("/project", {
      stack: "feature",
      run: async (args) => {
        calls.push(args);
        return JSON.stringify({ env: { DB_URL: URL, API_URL: "x" } });
      },
    });
    expect(url).toBe(URL);
    expect(calls).toStrictEqual([
      ["status", "--output-format", "json", "--stack", "feature"],
    ]);
  });

  it("names the CLI's error when no stack runs", async () => {
    await expect(
      localDbUrl("/project", {
        run: async () =>
          JSON.stringify({
            _tag: "Error",
            error: {
              message: "No managed stack exists for the selected project.",
            },
          }),
      }),
    ).rejects.toThrow(
      "--local found no running stack (No managed stack exists for the selected project.)",
    );
  });

  it("names the floor when the CLI is missing", async () => {
    await expect(
      localDbUrl("/project", {
        run: async () => {
          throw new Error("spawn supabase ENOENT");
        },
      }),
    ).rejects.toThrow("Install the Supabase CLI 3.2.0 or later");
  });

  it.each([
    ["[experimental]\nstack = true\n", BOTH],
    ["[experimental.stack]\nenabled = true\n", BOTH],
    ["[experimental.stack]\nenabled = false\n", {}],
    ["[api]\nport = 54321\n", {}],
  ])("selects the stack backend for %j", async (toml, expected) => {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-local-stack-"));
    try {
      mkdirSync(join(cwd, "supabase"));
      writeFileSync(join(cwd, "supabase", "config.toml"), toml);
      const seen: Readonly<Record<string, string>>[] = [];
      await localDbUrl(cwd, {
        env: {},
        run: async (_args, _cwd, env = {}) => {
          seen.push(env);
          return JSON.stringify({ env: { DB_URL: URL } });
        },
      });
      expect(seen).toStrictEqual([expected]);
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });

  it("asks again with the stack backend when a stack started with the variable alone is not found", async () => {
    const seen: Readonly<Record<string, string>>[] = [];
    const url = await localDbUrl("/project", {
      env: {},
      run: async (_args, _cwd, env = {}) => {
        seen.push(env);
        return JSON.stringify(
          env["SUPABASE_EXPERIMENTAL_STACK_ENABLED"] === "1"
            ? { env: { DB_URL: URL } }
            : { _tag: "Error", error: { message: "No such container" } },
        );
      },
    });
    expect(url).toBe(URL);
    expect(seen).toStrictEqual([{}, BOTH]);
  });

  it("leaves a SUPABASE_EXPERIMENTAL_STACK the caller set alone", async () => {
    const seen: Readonly<Record<string, string>>[] = [];
    await localDbUrl("/project", {
      env: { SUPABASE_EXPERIMENTAL_STACK: "0" },
      run: async (_args, _cwd, env = {}) => {
        seen.push(env);
        return JSON.stringify({ env: { DB_URL: URL } });
      },
    });
    expect(seen).toStrictEqual([{}]);
  });
});

describe(supabaseConfig, () => {
  it("reads the stack flag in both shapes", () => {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-stack-config-"));
    try {
      mkdirSync(join(cwd, "supabase"));
      const config = join(cwd, "supabase", "config.toml");
      writeFileSync(config, "[experimental]\nstack = true\n");
      expect(supabaseConfig(cwd).stack).toBe(true);
      writeFileSync(config, "[experimental.stack]\nenabled = false\n");
      expect(supabaseConfig(cwd).stack).toBe(false);
      writeFileSync(config, "[experimental.pgdelta]\nenabled = true\n");
      expect(supabaseConfig(cwd).stack).toBeUndefined();
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});
