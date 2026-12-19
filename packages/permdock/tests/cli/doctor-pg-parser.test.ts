import * as realPgParser from "@supabase/pg-parser";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import type { DoctorReport } from "../../src/cli/doctor/doctor.ts";

import { runDoctor } from "../../src/cli/doctor/doctor.ts";
import { pd172, unicodeLineAndColumn } from "../../src/cli/doctor/pg-parser.ts";
import {
  formatSupabaseSqlTools,
  inspectSupabaseSqlTools,
  resolvePeerFromApp,
} from "../../src/cli/shared/app-peer.ts";
import { NOW, project, quietIo, removeProjects } from "./doctor-kit.ts";

const isolatedDirs: string[] = [];

/**
 * Temp project outside the repo tree so `createRequire` cannot walk up into
 * `packages/permdock/node_modules`.
 */
function isolatedProject(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "permdock-app-peer-"));
  isolatedDirs.push(root);
  for (const [relative, content] of Object.entries(files)) {
    const path = join(root, relative);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  return root;
}

describe("app-peer Supabase SQL tool resolution", () => {
  afterAll(() => {
    for (const dir of isolatedDirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("resolves from the app first, then from better-supabase, and reports versions and install hints", () => {
    const cwd = isolatedProject({
      "package.json": "{}",
      "node_modules/@supabase/pg-parser/package.json": JSON.stringify({
        name: "@supabase/pg-parser",
        version: "0.1.7",
        main: "index.js",
      }),
      "node_modules/@supabase/pg-parser/index.js": "export {};\n",
      "node_modules/better-supabase/package.json": JSON.stringify({
        name: "better-supabase",
        version: "0.115.0",
      }),
      "node_modules/better-supabase/node_modules/@supabase/pg-topo/package.json":
        JSON.stringify({
          name: "@supabase/pg-topo",
          version: "1.0.0-alpha.10",
          main: "index.js",
        }),
      "node_modules/better-supabase/node_modules/@supabase/pg-topo/index.js":
        "export {};\n",
    });

    expect(resolvePeerFromApp(cwd, "@supabase/pg-parser")).toMatchObject({
      source: "app",
      version: "0.1.7",
    });
    expect(resolvePeerFromApp(cwd, "@supabase/pg-topo")).toMatchObject({
      source: "better-supabase",
      version: "1.0.0-alpha.10",
    });
    expect(resolvePeerFromApp(cwd, "@supabase/pg-delta")).toBeUndefined();

    const tools = inspectSupabaseSqlTools(cwd);
    expect(
      tools.map(({ name, installed, version, source, pin, installHint }) => ({
        name,
        installed,
        version,
        source,
        pin,
        installHint,
      })),
    ).toStrictEqual([
      {
        name: "@supabase/pg-parser",
        installed: true,
        version: "0.1.7",
        source: "app",
        pin: "0.1.7",
        installHint: "pnpm add -D @supabase/pg-parser@0.1.7",
      },
      {
        name: "@supabase/pg-topo",
        installed: true,
        version: "1.0.0-alpha.10",
        source: "better-supabase",
        pin: "1.0.0-alpha.10",
        installHint: "pnpm add -D @supabase/pg-topo@1.0.0-alpha.10",
      },
      {
        name: "@supabase/pg-delta",
        installed: false,
        version: undefined,
        source: undefined,
        pin: "1.0.0-alpha.66",
        installHint: "pnpm add -D @supabase/pg-delta@1.0.0-alpha.66",
      },
    ]);

    const summary = formatSupabaseSqlTools(tools);
    expect(summary).toContain("@supabase/pg-parser@0.1.7 (app)");
    expect(summary).toContain(
      "@supabase/pg-topo@1.0.0-alpha.10 (better-supabase)",
    );
    expect(summary).toContain(
      "@supabase/pg-delta missing (install: pnpm add -D @supabase/pg-delta@1.0.0-alpha.66)",
    );
  });
});

describe(unicodeLineAndColumn, () => {
  it("counts Unicode code points so surrogate pairs do not skew columns", () => {
    const sql = "SELECT '😀', FROM;";
    // Code point 12 is 'F' in FROM (UTF-16 index 13 because '😀' is 2 code units).
    expect(unicodeLineAndColumn(sql, 12)).toStrictEqual({
      line: 1,
      column: 13,
    });

    const multiline = "SELECT 'é😀',\r\nFROM;";
    // 14 code points precede 'F' on line 2 (12 before \r, then \r and \n).
    expect(unicodeLineAndColumn(multiline, 14)).toStrictEqual({
      line: 2,
      column: 1,
    });
  });
});

describe("PD172 @supabase/pg-parser grammar check", () => {
  afterAll(() => {
    removeProjects();
    for (const dir of isolatedDirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const loadReal = () =>
    Promise.resolve({
      module: realPgParser,
      version: "0.1.7",
      source: "better-supabase" as const,
    });

  it("uses db.major_version (default 17) and reports grammar version, file path and Unicode position", async () => {
    const cwd = project({
      "supabase/schemas/valid.sql":
        "create table public.notes (id uuid primary key);\n",
      "supabase/schemas/broken.sql": "SELECT '😀', FROM;\n",
    });

    const findings = await pd172({ cwd, config: {} }, { loadParser: loadReal });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      code: "PD172",
      severity: "error",
      target: "supabase/schemas/broken.sql:1:13",
    });
    expect(findings[0]?.message).toContain("PostgreSQL 17");
    expect(findings[0]?.message).toContain("supabase/schemas/broken.sql:1:13");
    expect(findings[0]?.message).toContain("from better-supabase");
  });

  it("uses db.major_version from supabase config when present", async () => {
    const seenVersions: number[] = [];
    const cwd = project({
      "supabase/config.toml": "[db]\nmajor_version = 16\n",
      "supabase/schemas/app.sql": "select 1;\n",
    });

    class MockParser {
      private readonly version: number | undefined;

      public constructor(opts?: { readonly version?: number }) {
        this.version = opts?.version;
        if (this.version !== undefined) {
          seenVersions.push(this.version);
        }
      }

      public parse(): Promise<{ readonly tree: Record<string, unknown> }> {
        return Promise.resolve({ tree: { version: this.version } });
      }
    }

    const findings = await pd172(
      { cwd, config: {} },
      {
        loadParser: () =>
          Promise.resolve({
            version: "0.1.7",
            source: "app" as const,
            module: {
              getSupportedVersions: () => [15, 16, 17],
              isSupportedVersion: (version) => [15, 16, 17].includes(version),
              PgParser: MockParser,
            },
          }),
      },
    );
    expect(findings).toStrictEqual([]);
    expect(seenVersions).toStrictEqual([16]);
  });

  it("marks missing @supabase/pg-parser as skipped with pinned install hints", async () => {
    const cwd = isolatedProject({
      "package.json": "{}",
      "supabase/schemas/app.sql": "select 1;\n",
    });
    const findings = await pd172(
      { cwd, config: {} },
      { loadParser: () => Promise.resolve(undefined) },
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      code: "PD172",
      severity: "info",
      target: "pg-parser:skipped",
    });
    expect(findings[0]?.message).toContain("skipped");
    expect(findings[0]?.message).toContain("PostgreSQL 17");
    expect(findings[0]?.fix).toContain("pnpm add -D @supabase/pg-parser@0.1.7");
    expect(findings[0]?.fix).toContain(
      "pnpm add -D @supabase/pg-topo@1.0.0-alpha.10",
    );
    expect(findings[0]?.fix).toContain(
      "pnpm add -D @supabase/pg-delta@1.0.0-alpha.66",
    );
  });

  it("marks Postgres 18 as skipped instead of certifying it with grammar 17", async () => {
    const cwd = project({
      "supabase/config.toml": "[db]\nmajor_version = 18\n",
      "supabase/schemas/app.sql": "select 1;\n",
    });
    const findings = await pd172({ cwd, config: {} }, { loadParser: loadReal });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      code: "PD172",
      severity: "info",
      target: "pg-parser:skipped:pg18",
    });
    expect(findings[0]?.message).toContain("skipped");
    expect(findings[0]?.message).toContain("db.major_version = 18");
    expect(findings[0]?.message).toContain(
      "will not certify PostgreSQL 18 with grammar 17",
    );
    expect(findings[0]?.fix).toContain("PostgreSQL 18 parser for SQL rewrites");
  });

  it("includes Supabase SQL tool status in runDoctor JSON and text output", async () => {
    const cwd = isolatedProject({
      "package.json": "{}",
      "supabase/schemas/app.sql": "select 1;\n",
    });
    const jsonResult = await runDoctor({
      cwd,
      config: {},
      only: ["pg-parser"],
      json: true,
      fix: false,
      strict: false,
      color: false,
      now: NOW,
      io: quietIo,
    });
    // SAFETY: runDoctor with json: true prints a DoctorReport.
    const parsed = JSON.parse(jsonResult.output) as DoctorReport;
    expect(parsed.tools?.map((tool) => tool.name)).toStrictEqual([
      "@supabase/pg-parser",
      "@supabase/pg-topo",
      "@supabase/pg-delta",
    ]);

    const textResult = await runDoctor({
      cwd,
      config: {},
      only: ["pg-parser"],
      json: false,
      fix: false,
      strict: false,
      color: false,
      now: NOW,
      io: quietIo,
    });
    expect(textResult.output).toContain("sql tools:");
    expect(textResult.output).toContain("@supabase/pg-parser");
    expect(textResult.output).toContain("@supabase/pg-topo");
    expect(textResult.output).toContain("@supabase/pg-delta");
  });
});
