import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { pd159 } from "../../src/cli/doctor/postgrest-schema.ts";

const SOURCES =
  'import { postgrestSources } from "permdock/supabase";\nexport const sources = postgrestSources(admin);\n';
const WITH_API =
  'import { postgrestSources } from "permdock/supabase";\nexport const sources = postgrestSources(admin, { api: { schema: "public" } });\n';
const DEFINED =
  'import { definePermDock } from "permdock/supabase";\nexport const app = definePermDock(policy, { client: () => admin });\n';

describe("doctor PD159", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function project(config?: string): string {
    const cwd = mkdtempSync(join(tmpdir(), "pd159-"));
    dirs.push(cwd);
    if (config !== undefined) {
      mkdirSync(join(cwd, "supabase"), { recursive: true });
      writeFileSync(join(cwd, "supabase/config.toml"), config);
    }
    return cwd;
  }

  const user = (cwd: string, text: string) => [
    { file: join(cwd, "src/permdock.ts"), text },
  ];

  it("warns when the sources read the permdock schema PostgREST does not expose", () => {
    const cwd = project();
    for (const text of [SOURCES, DEFINED]) {
      expect(pd159(cwd, {}, user(cwd, text))).toMatchObject([
        {
          code: "PD159",
          severity: "warning",
          message: expect.stringContaining(
            "src/permdock.ts reads permdock.subject_for through PostgREST",
          ),
          fix: expect.stringContaining("supabase.hook.api"),
        },
      ]);
    }
  });

  it("asks for the api option when the config sets supabase.hook.api", () => {
    const cwd = project();
    const config = { supabase: { hook: { api: { schema: "public" } } } };
    expect(pd159(cwd, config, user(cwd, SOURCES))).toMatchObject([
      {
        code: "PD159",
        message: expect.stringContaining("without the api option"),
      },
    ]);
    expect(pd159(cwd, config, user(cwd, WITH_API))).toStrictEqual([]);
  });

  it("warns when the call passes api and the config generates no wrappers", () => {
    const cwd = project();
    expect(pd159(cwd, {}, user(cwd, WITH_API))).toMatchObject([
      {
        code: "PD159",
        message: expect.stringContaining("no supabase.hook.api"),
      },
    ]);
  });

  it("passes when [api] schemas exposes permdock, a schema is named, or nothing reads through PostgREST", () => {
    const exposed = project('[api]\nschemas = ["public", "permdock"]\n');
    expect(pd159(exposed, {}, user(exposed, SOURCES))).toStrictEqual([]);
    const cwd = project();
    expect(
      pd159(
        cwd,
        {},
        user(cwd, SOURCES.replace("(admin)", '(admin, { schema: "authz" })')),
      ),
    ).toStrictEqual([]);
    expect(
      pd159(
        cwd,
        {},
        user(
          cwd,
          'import { definePermDock } from "permdock/supabase";\nexport const app = definePermDock(policy);\n',
        ),
      ),
    ).toStrictEqual([]);
  });
});
