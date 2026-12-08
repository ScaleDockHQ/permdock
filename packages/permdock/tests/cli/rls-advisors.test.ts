import { describe, expect, it } from "vitest";

import type { CliExec } from "../../src/cli/rls/advisors.ts";

import { runRlsAdvisors } from "../../src/cli/rls/advisors.ts";

const ROWS = {
  results: [
    {
      name: "function_search_path_mutable",
      level: "WARN",
      detail: "Function `public.badfn` has a role mutable search_path",
      remediation:
        "https://supabase.com/docs/guides/database/database-linter?lint=0011_function_search_path_mutable",
      cacheKey: "function_search_path_mutable_public_badfn_6ebc",
    },
    {
      name: "extension_versions_outdated",
      level: "INFO",
      detail: "Extension `pg_net` has an update",
      remediation: "https://supabase.com/docs",
      cacheKey: "extension_versions_outdated_pg_net",
    },
  ],
};

/** The same answer for both advisor types, unless `performance` is given. */
function fake(
  stdout: string,
  seen: string[][] = [],
  performance?: string,
): CliExec {
  return (command, args, options) => {
    if (args[0] === "issues") {
      // A Supabase CLI without `supabase issues`.
      return { status: 1, stdout: "", stderr: 'unknown command "issues"' };
    }
    seen.push([command, ...args, String(options.env["PATH"])]);
    const type = args[args.indexOf("--type") + 1];
    return {
      status: 0,
      stdout: type === "performance" ? (performance ?? stdout) : stdout,
      stderr: "",
    };
  };
}

const NO_ROWS = JSON.stringify({ results: [] });

describe("rls verify --advisors", () => {
  describe("supabase issues", () => {
    /** The document Supabase CLI 3.5.0 prints for `issues --output-format json`. */
    const ISSUES = {
      issues: [
        {
          id: "unindexed_foreign_keys",
          severity: "info",
          category: "performance",
          affected: [
            {
              id: "unindexed_foreign_keys_public_lines_lines_order_fkey",
              detail:
                "Table `public.lines` has a foreign key `lines_order_fkey` without a covering index.",
              severity: "info",
              remediation:
                "https://supabase.com/docs/guides/database/database-linter?lint=0001_unindexed_foreign_keys",
            },
          ],
        },
        {
          id: "rls_disabled_in_public",
          severity: "critical",
          category: "security",
          affected: [
            {
              id: "rls_disabled_in_public_public_notes",
              detail:
                "Table `public.notes` is public, but RLS has not been enabled.",
              severity: "critical",
              remediation: "https://supabase.com/docs",
            },
          ],
        },
      ],
      checks: [{ type: "security", status: "complete" }],
      message: "issues",
    };

    it("runs supabase issues per type and maps each affected object to a finding", async () => {
      const seen: string[][] = [];
      const result = await runRlsAdvisors({
        cwd: "/app",
        db: "postgresql://localhost/postgres",
        json: true,
        env: {},
        exec: (command, args) => {
          seen.push([command, ...args]);
          return { status: 0, stdout: JSON.stringify(ISSUES), stderr: "" };
        },
      });
      expect(seen).toStrictEqual(
        ["security", "performance"].map((type) => [
          "supabase",
          "issues",
          "--remote=postgresql://localhost/postgres",
          "--type",
          type,
          "--output-format",
          "json",
        ]),
      );
      expect(result.code).toBe(1);
      expect(JSON.parse(result.output)).toMatchObject({
        errors: 1,
        warnings: 0,
        findings: [
          {
            name: "unindexed_foreign_keys",
            level: "INFO",
            code: "PD053",
            cacheKey: "unindexed_foreign_keys_public_lines_lines_order_fkey",
          },
          { name: "rls_disabled_in_public", level: "ERROR", code: "PD050" },
        ],
      });
    });

    it("fails when supabase issues could not check a category", async () => {
      const result = await runRlsAdvisors({
        cwd: "/app",
        json: false,
        env: {},
        exec: () => ({
          status: 1,
          stdout: JSON.stringify({
            issues: [],
            checks: [{ type: "security", status: "unavailable" }],
          }),
          stderr: "",
        }),
      });
      expect(result).toStrictEqual({
        code: 2,
        output: "supabase issues could not check security",
      });
    });

    it("reports a connection error of supabase issues without running db advisors", async () => {
      const seen: string[][] = [];
      const result = await runRlsAdvisors({
        cwd: "/app",
        db: "postgresql://localhost:1/postgres",
        json: false,
        env: {},
        exec: (command, args) => {
          seen.push([command, ...args]);
          return {
            status: 1,
            stdout: JSON.stringify({
              _tag: "Error",
              error: {
                code: "DbConnectError",
                message: "failed to connect to postgres",
              },
            }),
            stderr: "",
          };
        },
      });
      expect(seen).toHaveLength(1);
      expect(result).toStrictEqual({
        code: 2,
        output: "supabase issues failed: failed to connect to postgres",
      });
    });

    it("notes beside unused_index that an index covering a key stays", async () => {
      const result = await runRlsAdvisors({
        cwd: "/app",
        json: false,
        env: {},
        exec: () => ({
          status: 0,
          stdout: JSON.stringify({
            issues: [
              {
                id: "unused_index",
                affected: [
                  {
                    id: "unused_index_public_lines_lines_order",
                    detail:
                      "Index `lines_order` on table `public.lines` has not been used",
                    severity: "info",
                    remediation: "https://supabase.com/docs",
                  },
                ],
              },
            ],
            checks: [],
          }),
          stderr: "",
        }),
      });
      expect(result.output).toContain(
        "Keep it when it is the only index that covers a foreign key (PD053)",
      );
    });
  });

  it("runs the security advisors on --remote=<url> and maps lints to doctor codes", async () => {
    const seen: string[][] = [];
    const result = await runRlsAdvisors({
      cwd: "/app",
      db: "postgresql://localhost/postgres",
      json: false,
      env: { PATH: "/usr/bin" },
      exec: fake(JSON.stringify(ROWS), seen, NO_ROWS),
    });
    expect(seen[0]?.slice(0, -1)).toStrictEqual([
      "supabase",
      "db",
      "advisors",
      "--remote=postgresql://localhost/postgres",
      "--type",
      "security",
      "--output-format",
      "json",
    ]);
    expect(seen[0]?.at(-1)).toMatch(/^\/app\/node_modules\/\.bin.\/usr\/bin$/u);
    expect(result.code).toBe(1);
    expect(result.output).toContain(
      "WARN function_search_path_mutable (PD048): Function `public.badfn` has a role mutable search_path",
    );
    expect(result.output).toContain("1 finding(s) at WARN or above");
  });

  it("maps the dynamic SQL lints 0031 and 0032 to PD140", async () => {
    const rows = {
      results: [
        "anon_dynamic_sql_function_executable",
        "authenticated_dynamic_sql_function_executable",
      ].map((name) => ({
        name,
        level: "ERROR",
        detail:
          "Function `public.exec_sql(query text)` appears to run SQL passed in `query`.",
        remediation: `https://supabase.com/docs/guides/database/database-linter?lint=${name}`,
        cacheKey: `${name}_public_exec_sql_query text`,
      })),
    };
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: true,
      env: {},
      exec: fake(JSON.stringify(rows), [], NO_ROWS),
    });
    expect(result.code).toBe(1);
    const data: unknown = JSON.parse(result.output);
    expect(data).toMatchObject({
      errors: 2,
      findings: [
        { name: "anon_dynamic_sql_function_executable", code: "PD140" },
        {
          name: "authenticated_dynamic_sql_function_executable",
          code: "PD140",
        },
      ],
    });
  });

  it("also runs the performance advisors and maps their lints to doctor codes", async () => {
    const seen: string[][] = [];
    const performance = JSON.stringify({
      results: [
        {
          name: "multiple_permissive_policies",
          level: "WARN",
          detail: "Table `public.jobs` has multiple permissive policies",
          remediation: "https://supabase.com/docs",
          cacheKey: "multiple_permissive_policies_public_jobs",
        },
        {
          name: "unindexed_foreign_keys",
          level: "INFO",
          detail: "Table `public.job_parties` has an unindexed foreign key",
          remediation: "https://supabase.com/docs",
          cacheKey: "unindexed_foreign_keys_public_job_parties",
        },
      ],
    });
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: true,
      env: {},
      exec: fake(NO_ROWS, seen, performance),
    });
    expect(seen.map((call) => call[call.indexOf("--type") + 1])).toStrictEqual([
      "security",
      "performance",
    ]);
    expect(result.code).toBe(1);
    expect(JSON.parse(result.output)).toMatchObject({
      warnings: 1,
      findings: [
        { name: "multiple_permissive_policies", code: "PD104" },
        { name: "unindexed_foreign_keys", code: "PD053" },
      ],
    });
  });

  it("lists a lint that both types report once", async () => {
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: true,
      env: {},
      exec: fake(JSON.stringify(ROWS)),
    });
    expect(JSON.parse(result.output)).toMatchObject({ warnings: 1 });
    expect(JSON.parse(result.output).findings).toHaveLength(2);
  });

  it("stops with the CLI's error when the performance run fails", async () => {
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: false,
      env: {},
      exec: fake(NO_ROWS, [], "not json"),
    });
    expect(result.code).toBe(2);
  });

  it("checks the local stack without a target flag and passes on INFO rows only", async () => {
    const seen: string[][] = [];
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: true,
      env: {},
      exec: fake(
        JSON.stringify({ results: ROWS.results.slice(1) }),
        seen,
        NO_ROWS,
      ),
    });
    // The local stack is the CLI's default target; no deprecated flag is sent.
    expect(seen[0]?.slice(0, 4)).toStrictEqual([
      "supabase",
      "db",
      "advisors",
      "--type",
    ]);
    expect(
      seen.flat().filter((arg) => /^--(local|db-url)/u.test(arg)),
    ).toStrictEqual([]);
    expect(result.code).toBe(0);
    expect(JSON.parse(result.output)).toMatchObject({
      errors: 0,
      warnings: 0,
      findings: [{ name: "extension_versions_outdated", level: "INFO" }],
    });
  });

  it("prints an install hint when the Supabase CLI is missing", async () => {
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: false,
      env: {},
      exec: () => ({
        status: null,
        stdout: "",
        stderr: "",
        error: new Error("spawnSync supabase ENOENT"),
      }),
    });
    expect(result).toStrictEqual({
      code: 2,
      output: expect.stringMatching(
        /install it with \S+ (?:add|install|i) -D supabase/u,
      ),
    });
  });

  it("spawns the Supabase CLI from PATH and reports it missing", async () => {
    const result = await runRlsAdvisors({
      cwd: import.meta.dirname,
      json: false,
      env: {},
    });
    expect(result.code).toBe(2);
    expect(result.output).toContain("pnpm add -D supabase");
  });

  it.each([
    ["stderr", "boom\n", "supabase db advisors failed: boom"],
    ["the exit status", "", "supabase db advisors failed: exit 3"],
  ])("falls back to %s when stdout is not JSON", async (_, stderr, output) => {
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: false,
      env: {},
      exec: () => ({ status: 3, stdout: "not json", stderr }),
    });
    expect(result).toStrictEqual({ code: 2, output });
  });

  it("reads missing fields of a malformed row as empty", async () => {
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: true,
      env: {},
      exec: fake(JSON.stringify({ results: [null] })),
    });
    expect(JSON.parse(result.output)).toMatchObject({
      findings: [{ name: "", level: "" }],
    });
  });

  it("reports the CLI's own error", async () => {
    const result = await runRlsAdvisors({
      cwd: "/app",
      json: false,
      env: {},
      exec: fake(
        JSON.stringify({
          _tag: "Error",
          error: {
            code: "DbConnectError",
            message: "failed to connect to postgres",
            suggestion: "Set `sslmode=disable`.",
          },
        }),
      ),
    });
    expect(result).toStrictEqual({
      code: 2,
      output:
        "supabase db advisors failed: failed to connect to postgres Set `sslmode=disable`.",
    });
  });
});
