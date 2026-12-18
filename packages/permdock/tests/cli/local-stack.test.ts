import { describe, expect, it } from "vitest";

import { localDbUrl } from "../../src/cli/core/local-stack.ts";

const URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
const ENABLED = { SUPABASE_EXPERIMENTAL_STACK_ENABLED: "1" };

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
      ["status", "--env", "--output-format", "json", "--stack", "feature"],
    ]);
  });

  it("reads flat DB_URL after progress lines", async () => {
    const url = await localDbUrl("/project", {
      run: async () =>
        `Reading stack status...\n${JSON.stringify({ DB_URL: URL, API_URL: "x" })}\n`,
    });
    expect(url).toBe(URL);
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
    ).rejects.toThrow("Install the Supabase CLI 3.6.0 or later");
  });

  it("leaves the config's stack flag to the Supabase CLI", async () => {
    const seen: Readonly<Record<string, string>>[] = [];
    await localDbUrl("/project", {
      env: {},
      run: async (_args, _cwd, env = {}) => {
        seen.push(env);
        return JSON.stringify({ env: { DB_URL: URL } });
      },
    });
    expect(seen).toStrictEqual([{}]);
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
    expect(seen).toStrictEqual([{}, ENABLED]);
  });

  it("leaves a SUPABASE_EXPERIMENTAL_STACK_ENABLED the caller set alone", async () => {
    const seen: Readonly<Record<string, string>>[] = [];
    await expect(
      localDbUrl("/project", {
        env: { SUPABASE_EXPERIMENTAL_STACK_ENABLED: "0" },
        run: async (_args, _cwd, env = {}) => {
          seen.push(env);
          return JSON.stringify({ _tag: "Error", error: { message: "none" } });
        },
      }),
    ).rejects.toThrow(
      "Start it with supabase start, on Supabase CLI 3.6.0 or later.",
    );
    expect(seen).toStrictEqual([{}]);
  });
});
