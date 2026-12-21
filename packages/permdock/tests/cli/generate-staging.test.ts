import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";

import type { PermDockPlugin } from "../../src/cli/generate/plugin.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { expandInputPaths, inputsKey } from "../../src/cli/generate/cache.ts";
import { projectContext } from "../../src/cli/generate/context.ts";
import { executeGenerate } from "../../src/cli/generate/execute.ts";
import {
  DEFAULT_OWNERSHIP_MANIFEST_PATH,
  OWNERSHIP_MANIFEST_VERSION,
  readOwnershipManifest,
} from "../../src/cli/generate/ownership.ts";
import { runGenerate } from "../../src/cli/generate/pipeline.ts";
import {
  PLUGIN_API_VERSION,
  definePlugin,
} from "../../src/cli/generate/plugin.ts";
import { powersync } from "../../src/cli/generate/plugins/powersync.ts";
import { rls } from "../../src/cli/generate/plugins/rls.ts";
import { readTextWithStaged } from "../../src/cli/generate/staged.ts";
import { watchReply } from "../../src/cli/generate/watch-worker.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { testGeneratePlugin } from "../../src/testing/index.ts";

const dirs: string[] = [];

function tempProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "permdock-staging-"));
  dirs.push(dir);
  return dir;
}

const permissions = definePermissions({
  post: resource({
    actions: ["read", "write"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
  roles: [
    role("member", [allow(permissions.post.read)], { on: "tenant" }),
    role(
      "admin",
      [allow(permissions.post.read), allow(permissions.post.write)],
      { on: "tenant" },
    ),
  ],
});

function writePolicyFixture(cwd: string): string {
  const file = join(cwd, "policy.ts");
  writeFileSync(
    file,
    [
      'import { allow, definePermissions, definePolicy, resource, role } from "permdock";',
      "export const permissions = definePermissions({",
      "  post: resource({",
      '    actions: ["read"],',
      '    relations: { org: { field: "orgId", memberOf: "tenant" } },',
      "  }),",
      "});",
      "export default definePolicy(permissions, {",
      '  scopes: { tenant: { key: "orgId" } },',
      "  subject: () => null,",
      '  roles: [role("member", [allow(permissions.post.read)], { on: "tenant" })],',
      "});",
      "",
    ].join("\n"),
    "utf8",
  );
  return "policy.ts";
}

describe("generate staging, caching, ownership, and plugin contract", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  describe("executeGenerate --only and unified config.gen task graph", () => {
    it("enforces configured budgets even when no plugin needs to emit", async () => {
      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      const result = await executeGenerate({
        cwd,
        config: { policy: policyPath, budgets: { bundle: 1 } },
        policyPath,
        only: [],
        check: true,
        dryRun: false,
        noCache: false,
      });
      expect(result.code).toBe(1);
      expect(result.output).toContain("budgets.bundle:");
    });

    it("skips config.gen when --only rls is requested", async () => {
      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      const config: PermDockConfig = {
        policy: policyPath,
        gen: { kinds: ["types"], out: "generated" },
        plugins: [rls({ out: "out/rls.sql" })],
      };

      const result = await executeGenerate({
        cwd,
        config,
        policyPath,
        only: ["rls"],
        check: false,
        dryRun: false,
        noCache: true,
      });

      expect(result.code).toBe(0);
      expect(existsSync(join(cwd, "out/rls.sql"))).toBe(true);
      expect(existsSync(join(cwd, "generated/types.ts"))).toBe(false);
      expect(result.run.files.map((file) => file.path)).toStrictEqual([
        "out/rls.sql",
      ]);
    });

    it("runs config.gen when --only gen is requested and skips other plugins", async () => {
      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      const config: PermDockConfig = {
        policy: policyPath,
        gen: { kinds: ["types"], out: "generated" },
        plugins: [rls({ out: "out/rls.sql" })],
      };

      const result = await executeGenerate({
        cwd,
        config,
        policyPath,
        only: ["gen"],
        check: false,
        dryRun: false,
        noCache: true,
      });

      expect(result.code).toBe(0);
      expect(existsSync(join(cwd, "generated/types.ts"))).toBe(true);
      expect(existsSync(join(cwd, "out/rls.sql"))).toBe(false);
      expect(result.run.files.map((file) => file.path)).toStrictEqual([
        "generated/types.ts",
      ]);
    });

    it("reports all files once across plugins and config.gen and rejects duplicates with config.gen", async () => {
      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      const config: PermDockConfig = {
        policy: policyPath,
        gen: { kinds: ["types"], out: "generated" },
        plugins: [rls({ out: "out/rls.sql" })],
      };

      const full = await executeGenerate({
        cwd,
        config,
        policyPath,
        only: [],
        check: false,
        dryRun: false,
        noCache: true,
      });

      expect(full.code).toBe(0);
      expect(full.run.files.map((file) => file.path).toSorted()).toStrictEqual([
        "generated/types.ts",
        "out/rls.sql",
      ]);
      expect(full.summary.created).toBe(2);

      const conflictingDir = tempProject();
      const conflictingPolicy = writePolicyFixture(conflictingDir);
      const clashPlugin = definePlugin({
        name: "clash",
        version: "1.0.0",
        plan: () => [{ id: "types", out: "generated/types.ts" }],
        emit: () => [{ path: "generated/types.ts", contents: "// conflict\n" }],
      });

      await expect(
        executeGenerate({
          cwd: conflictingDir,
          config: {
            policy: conflictingPolicy,
            gen: { kinds: ["types"], out: "generated" },
            plugins: [clashPlugin],
          },
          policyPath: conflictingPolicy,
          only: [],
          check: false,
          dryRun: false,
          noCache: true,
        }),
      ).rejects.toThrow(/both write generated\/types\.ts/u);

      expect(existsSync(join(conflictingDir, "generated/types.ts"))).toBe(
        false,
      );
      expect(readOwnershipManifest(conflictingDir)).toBeUndefined();
    });
  });

  describe("staged view across write, dry-run, check, and watch modes", () => {
    function stagedPairPlugins(seen: string[]): readonly PermDockPlugin[] {
      const upstream = definePlugin({
        name: "upstream",
        version: "1.0.0",
        plan: () => [{ id: "sql", out: "out/base.sql" }],
        emit: (task, model) => [
          {
            path: task.out,
            contents: `-- perms: ${model.permissions.map((p) => p.key).join(",")}\n`,
          },
        ],
      });

      const downstream = definePlugin({
        name: "downstream",
        version: "1.0.0",
        plan: () => [{ id: "manifest", out: "out/manifest.json", after: true }],
        emit: (task, _model, source) => {
          const text = readTextWithStaged(
            source?.cwd ?? "",
            "out/base.sql",
            source?.staged,
          );
          seen.push(text ?? "missing");
          return [
            {
              path: task.out,
              contents: `${JSON.stringify({ upstream: text ?? "missing" })}\n`,
            },
          ];
        },
      });

      return [upstream, downstream];
    }

    it("gives downstream tasks the staged view in dry-run, check, and write modes", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);
      const seen: string[] = [];
      const plugins = stagedPairPlugins(seen);

      // Seed stale content on disk to prove downstream reads staged content, not disk.
      mkdirSync(join(cwd, "out"), { recursive: true });
      writeFileSync(
        join(cwd, "out/base.sql"),
        "-- stale disk content\n",
        "utf8",
      );

      // 1. dry-run: downstream sees staged content, disk stays stale.
      const dryRun = await runGenerate({
        cwd,
        policy,
        plugins,
        config: {},
        ctx,
        check: false,
        dryRun: true,
        noCache: true,
      });
      expect(dryRun.code).toBe(0);
      expect(seen.at(-1)).toContain("post.read,post.write");
      expect(seen.at(-1)).not.toContain("stale disk content");
      expect(readFileSync(join(cwd, "out/base.sql"), "utf8")).toBe(
        "-- stale disk content\n",
      );
      expect(existsSync(join(cwd, "out/manifest.json"))).toBe(false);

      // 2. check: downstream sees staged content, reports drift, touches nothing.
      const checked = await runGenerate({
        cwd,
        policy,
        plugins,
        config: {},
        ctx,
        check: true,
        dryRun: false,
        noCache: true,
      });
      expect(checked.code).toBe(1);
      expect(seen.at(-1)).toContain("post.read,post.write");
      expect(existsSync(join(cwd, "out/manifest.json"))).toBe(false);

      // 3. write: writes both files using the staged view; subsequent check passes.
      const wrote = await runGenerate({
        cwd,
        policy,
        plugins,
        config: {},
        ctx,
        check: false,
        dryRun: false,
        noCache: true,
      });
      expect(wrote.code).toBe(0);
      expect(readFileSync(join(cwd, "out/manifest.json"), "utf8")).toContain(
        "post.read,post.write",
      );

      const clean = await runGenerate({
        cwd,
        policy,
        plugins,
        config: {},
        ctx,
        check: true,
        dryRun: false,
        noCache: true,
      });
      expect(clean.code).toBe(0);
    });

    it("uses the staged view in watch mode and includes ownership manifest in ignored written paths", async () => {
      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      writeFileSync(
        join(cwd, "permdock.config.ts"),
        [
          'import { definePlugin } from "permdock/cli";',
          "const up = definePlugin({",
          '  name: "up",',
          '  version: "1.0.0",',
          '  plan: () => [{ id: "a", out: "out/a.txt" }],',
          '  emit: (task) => [{ path: task.out, contents: "staged-from-up\\n" }],',
          "});",
          "const down = definePlugin({",
          '  name: "down",',
          '  version: "1.0.0",',
          '  plan: () => [{ id: "b", out: "out/b.txt", after: true }],',
          "  emit: (task, _model, source) => [{",
          "    path: task.out,",
          '    contents: `seen:${source?.staged?.get("out/a.txt") ?? "none"}`,',
          "  }],",
          "});",
          `export default { policy: ${JSON.stringify(policyPath)}, plugins: [up, down] };`,
          "",
        ].join("\n"),
        "utf8",
      );

      const reply = await watchReply({ cwd, only: [], noCache: true });

      expect(reply.ok).toBe(true);
      if (reply.ok) {
        expect(readFileSync(join(cwd, "out/b.txt"), "utf8")).toBe(
          "seen:staged-from-up\n",
        );
        expect(reply.written).toContain(
          join(cwd, DEFAULT_OWNERSHIP_MANIFEST_PATH),
        );
      }
    });
  });

  describe("preflight, duplicate phase rejection, and atomic failure", () => {
    it("rejects duplicate paths across before and after phases before writing anything", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);
      const samePluginClash = definePlugin({
        name: "clashing",
        version: "1.0.0",
        plan: () => [
          { id: "first", out: "out/shared.sql" },
          { id: "second", out: "out/shared.sql", after: true },
        ],
        emit: (task) => [{ path: task.out, contents: `-- ${task.id}\n` }],
      });

      await expect(
        runGenerate({
          cwd,
          policy,
          plugins: [samePluginClash],
          config: {},
          ctx,
          check: false,
          dryRun: false,
          noCache: true,
        }),
      ).rejects.toThrow(/both write out\/shared\.sql across phases/u);

      expect(existsSync(join(cwd, "out/shared.sql"))).toBe(false);
      expect(readOwnershipManifest(cwd)).toBeUndefined();
    });

    it("leaves project files and manifest untouched when a late generator fails", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);
      mkdirSync(join(cwd, "out"), { recursive: true });
      writeFileSync(join(cwd, "out/existing.txt"), "original\n", "utf8");

      const beforePlugin = definePlugin({
        name: "before-ok",
        version: "1.0.0",
        plan: () => [
          { id: "existing", out: "out/existing.txt" },
          { id: "brand-new", out: "out/new.txt" },
        ],
        emit: (task) => [{ path: task.out, contents: "updated\n" }],
      });

      const failingAfter = definePlugin({
        name: "after-boom",
        version: "1.0.0",
        plan: () => [{ id: "manifest", out: "out/manifest.json", after: true }],
        emit: () => {
          throw new Error("manifest synthesis failed");
        },
      });

      await expect(
        runGenerate({
          cwd,
          policy,
          plugins: [beforePlugin, failingAfter],
          config: {},
          ctx,
          check: false,
          dryRun: false,
          noCache: true,
        }),
      ).rejects.toThrow("manifest synthesis failed");

      expect(readFileSync(join(cwd, "out/existing.txt"), "utf8")).toBe(
        "original\n",
      );
      expect(existsSync(join(cwd, "out/new.txt"))).toBe(false);
      expect(existsSync(join(cwd, "out/manifest.json"))).toBe(false);
      expect(readOwnershipManifest(cwd)).toBeUndefined();
    });

    it("does not prune obsolete files or advance the manifest when a conflict occurs", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);

      // Run 1: emit out/old.txt and out/keep.txt so the manifest owns both.
      const firstPlugin = definePlugin({
        name: "alpha",
        version: "1.0.0",
        plan: () => [
          { id: "old", out: "out/old.txt" },
          { id: "keep", out: "out/keep.txt" },
        ],
        emit: (task) => [{ path: task.out, contents: `${task.id}\n` }],
      });

      await runGenerate({
        cwd,
        policy,
        plugins: [firstPlugin],
        config: {},
        ctx,
        check: false,
        dryRun: false,
        noCache: true,
      });
      const manifestBefore = readOwnershipManifest(cwd);
      expect(manifestBefore?.files.map((f) => f.path)).toStrictEqual([
        "out/keep.txt",
        "out/old.txt",
      ]);

      // Run 2: alpha drops out/old.txt (making it obsolete) AND conflicts with beta on out/keep.txt.
      const updatedAlpha = definePlugin({
        name: "alpha",
        version: "1.0.0",
        plan: () => [{ id: "keep", out: "out/keep.txt" }],
        emit: () => [{ path: "out/keep.txt", contents: "alpha-v2\n" }],
      });
      const conflictingBeta = definePlugin({
        name: "beta",
        version: "1.0.0",
        plan: () => [{ id: "keep", out: "out/keep.txt" }],
        emit: () => [{ path: "out/keep.txt", contents: "beta-v2\n" }],
      });

      await expect(
        runGenerate({
          cwd,
          policy,
          plugins: [updatedAlpha, conflictingBeta],
          config: {},
          ctx,
          check: false,
          dryRun: false,
          noCache: true,
          prune: true,
        }),
      ).rejects.toThrow(/alpha and beta both write out\/keep\.txt/u);

      // Obsolete file must still exist, keep.txt unchanged, manifest unchanged.
      expect(existsSync(join(cwd, "out/old.txt"))).toBe(true);
      expect(readFileSync(join(cwd, "out/keep.txt"), "utf8")).toBe("keep\n");
      expect(readOwnershipManifest(cwd)).toStrictEqual(manifestBefore);
    });
  });

  describe("cache invalidation for globs, config, upstream artifacts, and DB reads", () => {
    it("expands route globs and invalidates on additions, deletions, and edits", () => {
      const cwd = tempProject();
      mkdirSync(join(cwd, "routes"), { recursive: true });
      writeFileSync(join(cwd, "routes/a.ts"), "export const a = 1;\n", "utf8");

      expect(expandInputPaths(cwd, ["routes/**/*.ts"])).toStrictEqual([
        "routes/a.ts",
      ]);
      const key1 = inputsKey(cwd, ["routes/**/*.ts"]);

      // Adding a file matching the glob changes the key.
      writeFileSync(join(cwd, "routes/b.ts"), "export const b = 2;\n", "utf8");
      const key2 = inputsKey(cwd, ["routes/**/*.ts"]);
      expect(key2).not.toStrictEqual(key1);

      // Editing a matched file changes the key.
      writeFileSync(join(cwd, "routes/b.ts"), "export const b = 3;\n", "utf8");
      const key3 = inputsKey(cwd, ["routes/**/*.ts"]);
      expect(key3).not.toStrictEqual(key2);

      // Deleting a matched file returns the key to key1.
      rmSync(join(cwd, "routes/b.ts"));
      const key4 = inputsKey(cwd, ["routes/**/*.ts"]);
      expect(key4).toStrictEqual(key1);
    });

    it("invalidates cache on resolved config changes and upstream artifact hash changes", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);
      const cacheDir = join(cwd, ".cache");
      let upCalls = 0;
      let downCalls = 0;

      const up = definePlugin({
        name: "up",
        version: "1.0.0",
        plan: () => [{ id: "base", out: "out/base.txt" }],
        emit: (task, _model, source) => {
          upCalls += 1;
          return [
            {
              path: task.out,
              contents: `policy:${source?.config.policy ?? "default"}\n`,
            },
          ];
        },
      });
      const down = definePlugin({
        name: "down",
        version: "1.0.0",
        plan: () => [{ id: "derived", out: "out/derived.txt", after: true }],
        emit: (task, _model, source) => {
          downCalls += 1;
          return [
            {
              path: task.out,
              contents: `derived:${source?.staged?.get("out/base.txt") ?? ""}`,
            },
          ];
        },
      });

      await runGenerate({
        cwd,
        policy,
        plugins: [up, down],
        config: { policy: "a.ts" },
        ctx,
        check: false,
        dryRun: false,
        cacheDir,
      });
      expect(upCalls).toBe(1);
      expect(downCalls).toBe(1);

      // Second run with identical config hits per-task cache for both tasks.
      await runGenerate({
        cwd,
        policy,
        plugins: [up, down],
        config: { policy: "a.ts" },
        ctx,
        check: false,
        dryRun: false,
        cacheDir,
      });
      expect(upCalls).toBe(1);
      expect(downCalls).toBe(1);

      // Changing resolved config invalidates both upstream and downstream.
      await runGenerate({
        cwd,
        policy,
        plugins: [up, down],
        config: { policy: "b.ts" },
        ctx,
        check: false,
        dryRun: false,
        cacheDir,
      });
      expect(upCalls).toBe(2);
      expect(downCalls).toBe(2);
      expect(readFileSync(join(cwd, "out/derived.txt"), "utf8")).toBe(
        "derived:policy:b.ts\n",
      );
    });

    it("invalidates a cached plugin when the policy alone changes", async () => {
      const cwd = tempProject();
      const plugin = definePlugin({
        name: "roles",
        version: "1.0.0",
        plan: () => [{ id: "roles", out: "roles.json" }],
        emit: (task, model) => [
          { path: task.out, contents: JSON.stringify(model.roles) },
        ],
      });
      const input = {
        cwd,
        policy,
        plugins: [plugin],
        config: {},
        ctx: await projectContext(cwd),
        check: false,
        dryRun: false,
      };
      await runGenerate(input);
      expect((await runGenerate(input)).summary.skipped).toBe(1);
      const changed = definePolicy(permissions, {
        scopes: { tenant: { key: "orgId" } },
        subject: () => null,
        roles: [],
      });
      expect(
        (await runGenerate({ ...input, policy: changed })).summary.updated,
      ).toBe(1);
      expect(readFileSync(join(cwd, "roles.json"), "utf8")).toBe("[]");
    });

    it("bypasses cache reuse when db or readsDatabase is set", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);
      const cacheDir = join(cwd, ".cache");
      let calls = 0;

      const dbPlugin = definePlugin({
        name: "db-reader",
        version: "1.0.0",
        inputs: () => ({ files: [], options: {}, readsDatabase: true }),
        plan: () => [{ id: "inspect", out: "out/db.txt" }],
        emit: (task) => {
          calls += 1;
          return [{ path: task.out, contents: `call-${calls}\n` }];
        },
      });

      await runGenerate({
        cwd,
        policy,
        plugins: [dbPlugin],
        config: {},
        ctx,
        check: false,
        dryRun: false,
        cacheDir,
      });
      await runGenerate({
        cwd,
        policy,
        plugins: [dbPlugin],
        config: {},
        ctx,
        check: false,
        dryRun: false,
        cacheDir,
      });

      expect(calls).toBe(2);
    });

    it("declares schema inputs on powersync plugin and expands them for hashing", async () => {
      const cwd = tempProject();
      mkdirSync(join(cwd, "supabase/schemas"), { recursive: true });
      writeFileSync(
        join(cwd, "supabase/schemas/01_posts.sql"),
        "create table posts (id uuid primary key);\n",
        "utf8",
      );
      const ctx = await projectContext(cwd);
      const found = await powersync().inputs(ctx);
      expect(found.files).toContain("supabase/schemas");
      expect(expandInputPaths(cwd, found.files)).toContain(
        "supabase/schemas/01_posts.sql",
      );
    });
  });

  describe("plugin contract versioning", () => {
    it("stamps PLUGIN_API_VERSION and rejects incompatible apiVersion", async () => {
      const valid = definePlugin({
        name: "valid",
        version: "1.0.0",
        plan: () => [],
        emit: () => [],
      });
      expect(valid.apiVersion).toBe(PLUGIN_API_VERSION);

      expect(() =>
        definePlugin({
          // SAFETY: intentionally passing an unsupported version to verify runtime rejection
          apiVersion: 99 as typeof PLUGIN_API_VERSION,
          name: "future",
          version: "1.0.0",
          plan: () => [],
          emit: () => [],
        }),
      ).toThrow(/targets apiVersion 99; this CLI supports apiVersion 1/u);

      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      await expect(
        executeGenerate({
          cwd,
          config: {
            policy: policyPath,
            plugins: [{ ...valid, apiVersion: 2 }],
          },
          policyPath,
          only: [],
          check: false,
          dryRun: false,
          noCache: true,
        }),
      ).rejects.toThrow(
        /targets apiVersion 2; this CLI supports apiVersion 1/u,
      );
    });
  });

  describe("testGeneratePlugin conformance runner (rls)", () => {
    const fixtureDir = mkdtempSync(join(tmpdir(), "permdock-rls-conformance-"));
    const policyPath = writePolicyFixture(fixtureDir);

    afterAll(() => {
      rmSync(fixtureDir, { recursive: true, force: true });
    });

    testGeneratePlugin(rls({ out: "out/rls.sql" }), {
      cwd: fixtureDir,
      config: { policy: policyPath },
      policy,
    });
  });

  describe("testGeneratePlugin conformance runner (staged consumer)", () => {
    const stagedConsumer = definePlugin({
      name: "staged-consumer",
      version: "1.0.0",
      plan: () => [{ id: "summary", out: "out/summary.txt", after: true }],
      emit: (task, _model, source) => [
        {
          path: task.out,
          contents: `upstream=${source?.staged?.get("out/up.txt") ?? "none"}`,
        },
      ],
    });

    testGeneratePlugin(stagedConsumer, {
      policy,
      staged: new Map([["out/up.txt", "hello"]]),
      expectedStagedFiles: [
        { path: "out/summary.txt", contents: "upstream=hello" },
      ],
    });
  });

  describe("portable versioned ownership manifest", () => {
    it("retains unselected owners during partial --only runs", async () => {
      const cwd = tempProject();
      const policyPath = writePolicyFixture(cwd);
      const alpha = definePlugin({
        name: "alpha",
        version: "1.0.0",
        plan: () => [{ id: "a", out: "out/alpha.txt" }],
        emit: (task) => [{ path: task.out, contents: "alpha\n" }],
      });
      const beta = definePlugin({
        name: "beta",
        version: "1.0.0",
        plan: () => [{ id: "b", out: "out/beta.txt" }],
        emit: (task) => [{ path: task.out, contents: "beta\n" }],
      });

      await executeGenerate({
        cwd,
        config: { policy: policyPath, plugins: [alpha, beta] },
        policyPath,
        only: [],
        check: false,
        dryRun: false,
        noCache: true,
      });

      const fullManifest = readOwnershipManifest(cwd);
      expect(fullManifest?.schemaVersion).toBe(OWNERSHIP_MANIFEST_VERSION);
      expect(fullManifest?.files.map((f) => f.path)).toStrictEqual([
        "out/alpha.txt",
        "out/beta.txt",
      ]);

      // Partial `--only alpha` run must retain beta's ownership and not flag it stale.
      const partial = await executeGenerate({
        cwd,
        config: { policy: policyPath, plugins: [alpha, beta] },
        policyPath,
        only: ["alpha"],
        check: false,
        dryRun: false,
        noCache: true,
        prune: true,
      });

      expect(partial.run.stale).toStrictEqual([]);
      expect(existsSync(join(cwd, "out/beta.txt"))).toBe(true);
      expect(
        readOwnershipManifest(cwd)?.files.map((f) => ({
          path: f.path,
          plugin: f.plugin,
        })),
      ).toStrictEqual([
        { path: "out/alpha.txt", plugin: "alpha" },
        { path: "out/beta.txt", plugin: "beta" },
      ]);
    });

    it("reports stale outputs, previews removals, and never auto-deletes edited, scaffold, migration, or unmanaged files", async () => {
      const cwd = tempProject();
      const ctx = await projectContext(cwd);

      // Unmanaged file already in out/
      mkdirSync(join(cwd, "out"), { recursive: true });
      writeFileSync(join(cwd, "out/unmanaged.txt"), "keep me\n", "utf8");

      const v1 = definePlugin({
        name: "gen-files",
        version: "1.0.0",
        plan: () => [
          { id: "removable", out: "out/removable.txt" },
          { id: "edited", out: "out/edited.txt" },
          { id: "migration", out: "supabase/migrations/001_init.sql" },
          { id: "scaffold", out: "out/scaffold-example.ts" },
          { id: "current", out: "out/current.txt" },
        ],
        emit: (task) => [{ path: task.out, contents: `${task.id}-v1\n` }],
      });

      await runGenerate({
        cwd,
        policy,
        plugins: [v1],
        config: {},
        ctx,
        check: false,
        dryRun: false,
        noCache: true,
      });

      // User edits out/edited.txt on disk.
      writeFileSync(join(cwd, "out/edited.txt"), "user hand-edit\n", "utf8");

      // v2 only emits out/current.txt.
      const v2 = definePlugin({
        name: "gen-files",
        version: "1.0.0",
        plan: () => [{ id: "current", out: "out/current.txt" }],
        emit: (task) => [{ path: task.out, contents: `${task.id}-v1\n` }],
      });

      // Dry-run previews stale outputs without deleting anything.
      const preview = await runGenerate({
        cwd,
        policy,
        plugins: [v2],
        config: {},
        ctx,
        check: false,
        dryRun: true,
        prune: true,
        noCache: true,
      });
      expect(preview.stale).toStrictEqual([
        {
          path: "out/edited.txt",
          plugin: "gen-files",
          task: "edited",
          status: "preserved",
          reason: "edited",
        },
        {
          path: "out/removable.txt",
          plugin: "gen-files",
          task: "removable",
          status: "removable",
          reason: "stale",
        },
        {
          path: "out/scaffold-example.ts",
          plugin: "gen-files",
          task: "scaffold",
          status: "preserved",
          reason: "scaffold",
        },
        {
          path: "supabase/migrations/001_init.sql",
          plugin: "gen-files",
          task: "migration",
          status: "preserved",
          reason: "migration",
        },
      ]);
      expect(preview.diff).toContain("- out/removable.txt");
      expect(existsSync(join(cwd, "out/removable.txt"))).toBe(true);

      // Write with prune: true removes ONLY out/removable.txt.
      const pruned = await runGenerate({
        cwd,
        policy,
        plugins: [v2],
        config: {},
        ctx,
        check: false,
        dryRun: false,
        prune: true,
        noCache: true,
      });
      expect(pruned.code).toBe(0);
      expect(existsSync(join(cwd, "out/removable.txt"))).toBe(false);
      expect(existsSync(join(cwd, "out/edited.txt"))).toBe(true);
      expect(readFileSync(join(cwd, "out/edited.txt"), "utf8")).toBe(
        "user hand-edit\n",
      );
      expect(existsSync(join(cwd, "out/scaffold-example.ts"))).toBe(true);
      expect(existsSync(join(cwd, "supabase/migrations/001_init.sql"))).toBe(
        true,
      );
      expect(existsSync(join(cwd, "out/unmanaged.txt"))).toBe(true);
      expect(existsSync(join(cwd, "out/current.txt"))).toBe(true);
    });
  });
});
