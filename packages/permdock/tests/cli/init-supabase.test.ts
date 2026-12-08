import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { rmSync } from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import { run } from "../../src/cli/core/run.ts";
import { jsonData } from "./envelope.ts";

// Under the package, so the scaffold's `permdock`, `zod`, `jiti` and
// `@supabase/*` imports resolve the way they do in an application.
const TMP = path.join(import.meta.dirname, "../../tmp");
const dirs: string[] = [];

function project(): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(path.join(TMP, "init-supabase-"));
  dirs.push(dir);
  return dir;
}

type Finding = { readonly code: string; readonly severity: string };

/**
 * `permdock init --auth supabase --backend supabase` runs end to end: the steps
 * init prints (collect, generate, doctor) pass on the files it wrote, with no
 * hand edit.
 */
describe("permdock init on the Supabase backend", () => {
  afterAll(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  for (const framework of ["hono", "none"] as const) {
    it(`writes a ${framework} scaffold that collect, generate and doctor pass`, async () => {
      const cwd = project();
      const init = await run(
        [
          "init",
          "--auth",
          "supabase",
          "--backend",
          "supabase",
          "--feature",
          "rls",
          "--framework",
          framework,
          "--json",
        ],
        { cwd },
      );
      expect(init.code).toBe(0);
      const report: {
        readonly installDev: string;
        readonly written: readonly string[];
      } = jsonData(init.stdout);
      // The files import ./permissions without an extension: the CLI needs jiti.
      expect(report.installDev).toContain("jiti");
      expect(report.written).toContain(
        "supabase/schemas/public/tables/org_members.sql",
      );

      expect((await run(["collect", "--json"], { cwd })).code).toBe(0);
      const generate = await run(["generate", "--json"], { cwd });
      expect(generate.code).toBe(0);
      const hook = readFileSync(
        path.join(
          cwd,
          "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
        ),
        "utf8",
      );
      // The wrappers postgrestSources(client, { api: {} }) calls through the Data API.
      expect(hook).toContain('"public"."permdock_subject_for"');
      expect(hook).toContain('"public"."org_members"');
      expect(
        existsSync(
          path.join(cwd, "supabase/schemas/public/policies/permdock.sql"),
        ),
      ).toBe(true);

      const doctor = await run(["doctor", "--json"], { cwd });
      const findings: readonly Finding[] = jsonData(doctor.stdout).findings;
      expect(
        findings.filter((finding) => finding.severity === "error"),
      ).toStrictEqual([]);
      expect(doctor.code).toBe(0);
    }, 60_000);
  }
});
