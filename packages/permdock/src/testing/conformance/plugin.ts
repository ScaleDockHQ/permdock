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

import {
  isPermDockPlugin,
  PLUGIN_API_VERSION,
} from "../../cli/generate/plugin.ts";

export type GeneratePluginConformanceOptions = {
  /** Project root for plugin execution; defaults to `"/permdock-conformance"`. */
  readonly cwd?: string;
  readonly policy: Policy;
  /**
   * Optional precompiled policy model (use `policyModel(policy)` in Node
   * tests).
   */
  readonly model?: PolicyModel;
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

const EMPTY_MODEL: PolicyModel = {
  v: 1,
  permissions: [],
  roles: [],
  grants: [],
  scopes: [],
  resources: [],
  levels: {},
  orderedLevels: [],
  seeds: null,
};

function defaultContext(cwd: string): ProjectContext {
  return {
    cwd,
    supabase: undefined,
    supabaseError: undefined,
    schemaDir: undefined,
    schemaFiles: [],
    migrations: [],
    packageManager: undefined,
  };
}

function assertRelativeOutputPath(out: string, pluginName: string): void {
  const normalized = out.replaceAll("\\", "/").trim();
  if (
    normalized === "" ||
    normalized.startsWith("/") ||
    /^[a-zA-Z]:/u.test(normalized) ||
    normalized.split("/").includes("..")
  ) {
    throw new Error(
      `plugin ${pluginName}: output path "${out}" must be relative to the project root`,
    );
  }
}

/**
 * Conformance suite for a `definePlugin()` generate plugin. Validates plugin
 * metadata, `apiVersion`, declared inputs, deterministic relative outputs, and
 * staged-file handling without mutating inputs.
 */
export function testGeneratePlugin(
  plugin: PermDockPlugin,
  options: GeneratePluginConformanceOptions,
): void {
  const resolveContext = (): {
    readonly cwd: string;
    readonly ctx: ProjectContext;
    readonly model: PolicyModel;
    readonly source: EmitSource;
  } => {
    const cwd = options.cwd ?? "/permdock-conformance";
    const ctx = options.ctx ?? defaultContext(cwd);
    const model = options.model ?? EMPTY_MODEL;
    const source: EmitSource = {
      cwd,
      config: options.config ?? {},
      policy: options.policy,
    };
    return { cwd, ctx, model, source };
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
    const { ctx, model } = resolveContext();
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
        assertRelativeOutputPath(task.out, plugin.name),
      ).not.toThrow();
    }
  });

  it("emits deterministic output", async () => {
    const { ctx, model, source } = resolveContext();
    const tasks = await plugin.plan(model, ctx);
    for (const task of tasks) {
      const first = await plugin.emit(task, model, source);
      const second = await plugin.emit(task, model, source);
      expect([...second]).toStrictEqual([...first]);
      expect(second.notes ?? []).toStrictEqual(first.notes ?? []);
      for (const file of first) {
        expect(() =>
          assertRelativeOutputPath(file.path, plugin.name),
        ).not.toThrow();
        expect(file.contents).toBeTypeOf("string");
      }
    }
  });

  it("handles staged files in memory without mutating them", async () => {
    const { ctx, model, source } = resolveContext();
    const tasks = await plugin.plan(model, ctx);
    const staged: StagedFiles =
      options.staged ?? new Map([["__staged__/probe.sql", "-- staged\n"]]);
    const beforeStaged = [...staged.entries()];
    const emitted: EmittedFile[] = [];
    for (const task of tasks) {
      const files = await plugin.emit(task, model, { ...source, staged });
      emitted.push(...files);
    }
    expect([...staged.entries()]).toStrictEqual(beforeStaged);
    if (options.expectedStagedFiles !== undefined) {
      expect(emitted).toStrictEqual(options.expectedStagedFiles);
    }
    if (options.assertStaged !== undefined) {
      await options.assertStaged(emitted, staged);
    }
  });
}
