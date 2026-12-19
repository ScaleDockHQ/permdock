import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, it } from "vitest";

import type { ProjectContext } from "../../cli/generate/context.ts";
import type { PolicyModel } from "../../cli/generate/model.ts";
import type {
  EmittedFile,
  EmitSource,
  PermDockPlugin,
  StagedFiles,
} from "../../cli/generate/plugin.ts";
import type { PermDockConfig } from "../../cli/types.ts";
import type { Policy } from "../../core/policy-types.ts";

import { projectContext } from "../../cli/generate/context.ts";
import { policyModel } from "../../cli/generate/model.ts";
import {
  isPermDockPlugin,
  PLUGIN_API_VERSION,
} from "../../cli/generate/plugin.ts";
import { assertProjectRelativePath } from "../../cli/generate/staged.ts";

export type GeneratePluginConformanceOptions = {
  /** Project root for plugin execution; defaults to a fresh temporary directory. */
  readonly cwd?: string;
  readonly policy: Policy;
  readonly config?: PermDockConfig;
  readonly ctx?: ProjectContext;
  /** Optional staged files passed to `emit` during staged-file verification. */
  readonly staged?: StagedFiles;
  /** Optional expected files emitted when `staged` is supplied. */
  readonly expectedStagedFiles?: readonly EmittedFile[];
  /** Optional assertion run on the files emitted when `staged` is supplied. */
  readonly assertStaged?: (
    emitted: readonly EmittedFile[],
    staged: StagedFiles,
  ) => void | Promise<void>;
};

function snapshotDisk(cwd: string): ReadonlyMap<string, string> {
  const snapshot = new Map<string, string>();
  if (!existsSync(cwd)) {
    return snapshot;
  }
  for (const entry of readdirSync(cwd, {
    recursive: true,
    withFileTypes: true,
  })) {
    if (!entry.isFile()) {
      continue;
    }
    const abs = path.join(entry.parentPath, entry.name);
    const rel = path.relative(cwd, abs).replaceAll("\\", "/");
    if (rel.startsWith("node_modules/")) {
      continue;
    }
    snapshot.set(rel, readFileSync(abs, "utf8"));
  }
  return snapshot;
}

/**
 * Conformance suite for a `definePlugin()` generate plugin. Validates plugin
 * metadata, `apiVersion`, declared inputs, deterministic output without direct
 * disk writes, and staged-file handling.
 */
export function testGeneratePlugin(
  plugin: PermDockPlugin,
  options: GeneratePluginConformanceOptions,
): void {
  const withContext = async (
    run: (resolved: {
      readonly cwd: string;
      readonly ctx: ProjectContext;
      readonly model: PolicyModel;
      readonly source: EmitSource;
    }) => Promise<void>,
  ): Promise<void> => {
    const ownedDir =
      options.cwd === undefined
        ? mkdtempSync(path.join(tmpdir(), "permdock-plugin-conformance-"))
        : undefined;
    const cwd = options.cwd ?? ownedDir ?? ".";
    try {
      const ctx = options.ctx ?? (await projectContext(cwd));
      const model = policyModel(options.policy);
      const source: EmitSource = {
        cwd,
        config: options.config ?? {},
        policy: options.policy,
      };
      await run({ cwd, ctx, model, source });
    } finally {
      if (ownedDir !== undefined) {
        rmSync(ownedDir, { recursive: true, force: true });
      }
    }
  };

  it("declares valid metadata and supported apiVersion", () => {
    expect(isPermDockPlugin(plugin)).toBe(true);
    expect(Object.isFrozen(plugin)).toBe(true);
    expect(plugin.apiVersion).toBe(PLUGIN_API_VERSION);
    expect(plugin.name.trim().length).toBeGreaterThan(0);
    expect(plugin.version.trim().length).toBeGreaterThan(0);
    expect(Object.isFrozen(plugin.after)).toBe(true);
    expect(plugin.after).not.toContain(plugin.name);
    if (plugin.conflicts !== undefined) {
      expect(Object.isFrozen(plugin.conflicts)).toBe(true);
      expect(plugin.conflicts).not.toContain(plugin.name);
    }
  });

  it("declares well-formed inputs and unique relative task paths", async () => {
    await withContext(async ({ cwd, ctx, model }) => {
      const declared = await plugin.inputs(ctx);
      expect(Array.isArray(declared.files)).toBe(true);
      for (const file of declared.files) {
        expect(file).toBeTypeOf("string");
        expect(file.trim().length).toBeGreaterThan(0);
      }
      const tasks = await plugin.plan(model, ctx);
      const ids = new Set<string>();
      for (const task of tasks) {
        expect(task.id.trim().length).toBeGreaterThan(0);
        expect(ids.has(task.id)).toBe(false);
        ids.add(task.id);
        expect(() =>
          assertProjectRelativePath(cwd, task.out, plugin.name),
        ).not.toThrow();
      }
    });
  });

  it("emits deterministic output without writing directly to disk", async () => {
    await withContext(async ({ cwd, ctx, model, source }) => {
      const tasks = await plugin.plan(model, ctx);
      const beforeDisk = snapshotDisk(cwd);
      for (const task of tasks) {
        const first = await plugin.emit(task, model, source);
        const second = await plugin.emit(task, model, source);
        expect([...second]).toStrictEqual([...first]);
        expect(second.notes ?? []).toStrictEqual(first.notes ?? []);
        for (const file of first) {
          expect(() =>
            assertProjectRelativePath(cwd, file.path, plugin.name),
          ).not.toThrow();
          expect(file.contents).toBeTypeOf("string");
        }
      }
      expect(snapshotDisk(cwd)).toStrictEqual(beforeDisk);
    });
  });

  it("handles staged files in memory without mutating them or touching disk", async () => {
    await withContext(async ({ cwd, ctx, model, source }) => {
      const tasks = await plugin.plan(model, ctx);
      const staged: StagedFiles =
        options.staged ?? new Map([["__staged__/probe.sql", "-- staged\n"]]);
      const beforeStaged = [...staged.entries()];
      const beforeDisk = snapshotDisk(cwd);
      const emitted: EmittedFile[] = [];
      for (const task of tasks) {
        const files = await plugin.emit(task, model, { ...source, staged });
        emitted.push(...files);
      }
      expect([...staged.entries()]).toStrictEqual(beforeStaged);
      expect(snapshotDisk(cwd)).toStrictEqual(beforeDisk);
      if (options.expectedStagedFiles !== undefined) {
        expect(emitted).toStrictEqual(options.expectedStagedFiles);
      }
      if (options.assertStaged !== undefined) {
        await options.assertStaged(emitted, staged);
      }
    });
  });
}
