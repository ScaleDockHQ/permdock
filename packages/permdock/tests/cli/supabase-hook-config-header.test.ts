import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { supabaseHookSql } from "../../src/cli/supabase-hook/supabase-hook.ts";
import { tableMembershipSource } from "../../src/supabase/index.ts";

const scopes = [{ name: "organization", key: "organization_id" }];
const config = {
  policy: "p.ts",
  supabase: {
    hook: { memberships: [tableMembershipSource({ table: "memberships" })] },
  },
};
const dirs: string[] = [];

const projectWith = (file: string, text: string): string => {
  const cwd = mkdtempSync(join(tmpdir(), "permdock-hook-header-"));
  dirs.push(cwd);
  mkdirSync(join(cwd, "supabase"));
  writeFileSync(join(cwd, "supabase", file), text);
  return cwd;
};

describe("supabase hook header", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  it("prints the TOML block for config.toml without a project", () => {
    const { sql } = supabaseHookSql(scopes, config);

    expect(sql).toContain("-- supabase/config.toml:\n--   [auth]\n");
    expect(sql).toContain("--   [auth.hook.custom_access_token]\n");
  });

  it("prints a JSON block for a project on config.jsonc", () => {
    const cwd = projectWith("config.jsonc", "{}\n");
    const { sql } = supabaseHookSql(scopes, config, {}, undefined, cwd);

    expect(sql).toContain(
      '-- supabase/config.jsonc:\n--   {\n--     "auth": {\n',
    );
    expect(sql).toContain('--       "jwt_expiry": 900,\n');
    expect(sql).not.toContain("[auth.hook.custom_access_token]");
  });

  it("keeps the TOML block for a project on config.toml", () => {
    const cwd = projectWith("config.toml", "");
    const { sql } = supabaseHookSql(scopes, config, {}, undefined, cwd);

    expect(sql).toContain("-- supabase/config.toml:\n--   [auth]\n");
  });
});
