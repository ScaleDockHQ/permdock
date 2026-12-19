import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { PermDockPlugin } from "../../src/cli/generate/plugin.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { run } from "../../src/cli/core/run.ts";
import { projectContext } from "../../src/cli/generate/context.ts";
import { policyModel } from "../../src/cli/generate/model.ts";
import { runGenerate } from "../../src/cli/generate/pipeline.ts";
import { quietIo } from "../../src/cli/generate/plugin.ts";
import { rls } from "../../src/cli/generate/plugins/rls.ts";
import { supabaseHook } from "../../src/cli/generate/plugins/supabase-hook.ts";
import { supabase } from "../../src/cli/generate/plugins/supabase.ts";
import { requirePolicy } from "../../src/cli/project/load.ts";
import { runSupabase } from "../../src/cli/supabase-hook/supabase-hook.ts";
import { tableMembershipSource } from "../../src/supabase/index.ts";

const POLICY = join(import.meta.dirname, "../fixtures/named-scopes.ts");

const config: PermDockConfig = {
  policy: POLICY,
  rls: { actions: { accept: "none", disable: "none", pay: "none" } },
  supabase: {
    hook: {
      memberships: [
        tableMembershipSource({
          table: "memberships",
          columns: {
            via: "via",
            expiresAt: "expires_at",
            managedBy: "managed_by",
            seats: "seats",
          },
        }),
      ],
    },
  },
};

function filesOf(dir: string): Record<string, string> {
  return Object.fromEntries(
    readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter(
        (entry) =>
          entry.isFile() &&
          !entry.parentPath.includes("node_modules") &&
          !entry.parentPath.includes(".permdock"),
      )
      .map((entry) => {
        const path = join(entry.parentPath, entry.name);
        return [path.slice(dir.length + 1), readFileSync(path, "utf8")];
      }),
  );
}

describe("supabase plugin", () => {
  const dirs: string[] = [];

  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  async function generate(
    plugins: readonly PermDockPlugin[],
    given: PermDockConfig = config,
  ): Promise<{ readonly code: number; readonly dir: string }> {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-supabase-plugin-"));
    dirs.push(cwd);
    const policy = await requirePolicy(cwd, POLICY, "missing policy");
    const result = await runGenerate({
      cwd,
      policy,
      config: given,
      plugins,
      ctx: await projectContext(cwd),
      check: false,
      dryRun: false,
    });
    return { code: result.code, dir: cwd };
  }

  it("writes what rls(), supabaseHook() and supabase inspect write", async () => {
    const combined = await generate([supabase()]);
    const separate = await generate([rls(), supabaseHook()]);
    const inspected = await runSupabase({
      cwd: separate.dir,
      config,
      rest: ["inspect"],
      check: false,
      out: true,
      io: { stdout: () => undefined, stderr: () => undefined },
    });
    expect(combined.code).toBe(0);
    expect(inspected.code).toBe(0);
    expect(filesOf(combined.dir)).toStrictEqual(filesOf(separate.dir));
    expect(Object.keys(filesOf(combined.dir))).toContain(
      "permdock.manifest.json",
    );
  });

  it.each([
    ["supabase()", () => [supabase()]],
    ["rls() and supabaseHook()", () => [rls(), supabaseHook()]],
  ] as const)(
    "%s write nothing on --check or --dry-run, and --check reports the drift",
    async (_name, plugins) => {
      const { dir } = await generate(plugins());
      const fresh = filesOf(dir);
      const hookFile = Object.keys(fresh).find((path) =>
        path.endsWith("hook.sql"),
      );
      expect(hookFile).toBeDefined();
      // Stale: one output changed by hand. Missing: the manifest deleted.
      writeFileSync(join(dir, String(hookFile)), "-- edited by hand\n");
      rmSync(join(dir, "permdock.manifest.json"), { force: true });
      const before = filesOf(dir);
      const policy = await requirePolicy(dir, POLICY, "missing policy");
      for (const mode of [
        { check: true, dryRun: false },
        { check: false, dryRun: true },
      ]) {
        const result = await runGenerate({
          cwd: dir,
          policy,
          config,
          plugins: plugins(),
          ctx: await projectContext(dir),
          noCache: true,
          ...mode,
        });
        expect(filesOf(dir)).toStrictEqual(before);
        const drifted = result.files
          .filter((file) => file.outcome !== "unchanged")
          .map((file) => file.path)
          .toSorted();
        expect(drifted).toStrictEqual(
          [
            String(hookFile),
            ...("permdock.manifest.json" in fresh
              ? ["permdock.manifest.json"]
              : []),
          ].toSorted(),
        );
        expect(result.code).toBe(mode.check ? 1 : 0);
      }
    },
  );

  it("writes the split hook part once on a fresh run", async () => {
    // The sql task's split `hook` part and the plugin's hook task plan the same
    // file; a fresh run used to stage it twice and fail the second rename.
    const split: PermDockConfig = {
      ...config,
      rls: {
        ...config.rls,
        split: ["helpers", "seeds", "indexes", "policies", "hook"],
      },
    };
    const { code, dir } = await generate(
      [supabase({ seeds: { out: "-" } })],
      split,
    );
    expect(code).toBe(0);
    const paths = Object.keys(filesOf(dir));
    const hooks = paths.filter((path) =>
      path.endsWith("custom_access_token_hook.sql"),
    );
    expect(hooks).toHaveLength(1);
    expect(paths.filter((path) => path.includes(".permdock-"))).toStrictEqual(
      [],
    );
    // The manifest reads the policies the same run wrote: one run is current.
    const checked = await runGenerate({
      cwd: dir,
      policy: await requirePolicy(dir, POLICY, "missing policy"),
      config: split,
      plugins: [supabase({ seeds: { out: "-" } })],
      ctx: await projectContext(dir),
      noCache: true,
      check: true,
      dryRun: false,
    });
    expect(
      checked.files.filter((file) => file.outcome !== "unchanged"),
    ).toStrictEqual([]);
    expect(checked.code).toBe(0);
  });

  it.each([
    ["config.toml", "[auth.hook.custom_access_token]"],
    ["config.jsonc", '"custom_access_token": {'],
    ["config.json", '"custom_access_token": {'],
  ])(
    "prints the hook config block for supabase/%s in its format",
    async (file, expected) => {
      const cwd = mkdtempSync(join(tmpdir(), "permdock-supabase-plugin-"));
      dirs.push(cwd);
      mkdirSync(join(cwd, "supabase"));
      writeFileSync(
        join(cwd, "supabase", file),
        file.endsWith(".toml") ? "" : "{}\n",
      );
      const result = await runGenerate({
        cwd,
        policy: await requirePolicy(cwd, POLICY, "missing policy"),
        config,
        plugins: [supabase()],
        ctx: await projectContext(cwd),
        check: false,
        dryRun: false,
      });
      const notes = result.notes.join("\n");
      expect(notes).toContain(`add to supabase/${file}:`);
      expect(notes).toContain(expected);
      if (!file.endsWith(".toml")) {
        const start = notes.indexOf(`add to supabase/${file}:`);
        const block = notes.slice(
          notes.indexOf("{", start),
          notes.indexOf("\n}", start) + 2,
        );
        expect(JSON.parse(block)).toStrictEqual({
          auth: {
            jwt_expiry: 900,
            hook: {
              custom_access_token: {
                enabled: true,
                uri: "pg-functions://postgres/permdock/custom_access_token_hook",
              },
            },
          },
        });
      }
    },
  );

  it("is current after one run on a fresh plain Supabase project", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-plain-"));
    dirs.push(cwd);
    cpSync(join(import.meta.dirname, "fixtures/plain-supabase"), cwd, {
      recursive: true,
    });
    const wrote = await run(["generate"], { cwd });
    expect(wrote.code).toBe(0);
    expect(`${wrote.stdout}${wrote.stderr}`).toContain(
      "add to supabase/config.jsonc:",
    );
    const checked = await run(["generate", "--check", "--no-cache"], { cwd });
    expect({ code: checked.code, out: checked.stdout }).toMatchObject({
      code: 0,
    });
  });

  it("writes the first seeds migration only after a migration creates role_permissions", async () => {
    const split: PermDockConfig = {
      ...config,
      rls: {
        ...config.rls,
        split: ["helpers", "seeds", "indexes", "policies", "hook"],
      },
    };
    const plugins = () => [
      supabase({ seeds: { out: "supabase/migrations/" } }),
    ];
    const cwd = mkdtempSync(join(tmpdir(), "permdock-supabase-plugin-"));
    dirs.push(cwd);
    mkdirSync(join(cwd, "supabase/migrations"), { recursive: true });
    const once = async () =>
      runGenerate({
        cwd,
        policy: await requirePolicy(cwd, POLICY, "missing policy"),
        config: split,
        plugins: plugins(),
        ctx: await projectContext(cwd),

        check: false,
        dryRun: false,
      });
    const fresh = await once();
    // A second run settles the cache on the files the first one wrote.
    await once();
    expect(readdirSync(join(cwd, "supabase/migrations"))).toStrictEqual([]);
    expect(fresh.notes.join("\n")).toMatch(
      /no migration in supabase\/migrations creates permdock\.role_permissions/u,
    );
    // What supabase db schema declarative sync writes from the helpers file. The
    // generate cache keys on the migrations, so the cached run sees it.
    writeFileSync(
      join(cwd, "supabase/migrations/20260101000000_permdock.sql"),
      "CREATE TABLE permdock.role_permissions (role text);\n",
    );
    await once();
    const names = readdirSync(join(cwd, "supabase/migrations")).toSorted();
    expect(names).toHaveLength(2);
    expect(names[1]).toMatch(/_permdock_seeds\.sql$/u);
  });

  it("skips the hook and the manifest on request", async () => {
    const { dir } = await generate([
      supabase({ hook: false, manifest: false }),
    ]);
    expect(Object.keys(filesOf(dir))).toStrictEqual(["permdock.sql"]);
  });

  it("refuses to run next to rls() or supabaseHook()", async () => {
    await expect(generate([supabase(), rls()])).rejects.toThrow(
      /already emits what 'rls' emits/u,
    );
    await expect(generate([supabaseHook(), supabase()])).rejects.toThrow(
      /already emits what 'supabase' emits/u,
    );
  });

  it("writes the hook and the manifest where the options say", async () => {
    const { code, dir } = await generate([
      supabase({
        out: "sql/rls.sql",
        hook: { out: "sql/hook.sql", schema: "permdock", budget: "1024" },
        manifest: "sql/manifest.json",
      }),
    ]);
    expect(code).toBe(0);
    expect(Object.keys(filesOf(dir))).toStrictEqual(
      expect.arrayContaining([
        "sql/rls.sql",
        "sql/hook.sql",
        "sql/manifest.json",
      ]),
    );
  });

  it("emits nothing for the hook and manifest tasks without a project", async () => {
    const plugin = supabase();
    const model = policyModel(
      await requirePolicy(process.cwd(), POLICY, "missing policy"),
    );
    expect(
      await plugin.emit({ id: "hook", out: "h.sql" }, model),
    ).toStrictEqual([]);
  });

  it("fails when the hook has no configuration", async () => {
    await expect(
      generate([supabase()], {
        policy: POLICY,
        rls: { actions: { accept: "none", disable: "none", pay: "none" } },
      }),
    ).rejects.toThrow(/supabase\.hook/u);
  });

  it("gives the generators a sink that drops their output", () => {
    expect(quietIo.stdout()).toBeUndefined();
    expect(quietIo.stderr()).toBeUndefined();
  });

  it("reports a hook option the writer refuses as a config error", async () => {
    await expect(
      generate([supabase({ hook: { budget: "not-a-number" } })]),
    ).rejects.toThrow(/budget/u);
  });
});
