import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";

import type { Policy } from "../../core/policy-types.ts";
import type { PermDockConfig } from "../types.ts";
import type { ProjectContext } from "./context.ts";
import type { PolicyModel } from "./model.ts";
import type { StaleOutput } from "./ownership.ts";
import type {
  EmittedFile,
  PermDockPlugin,
  PluginEmit,
  PluginInputs,
  PluginTask,
  StagedFiles,
} from "./plugin.ts";

import { canonicalJson } from "../../core/canonical-json.ts";
import { CliError } from "../core/errors.ts";
import { applyFiles, planFiles } from "../core/files.ts";
import { withPluginOutputs } from "../project/config.ts";
import { withSqlMemo } from "../sql/memo.ts";
import {
  cacheDirectory,
  cacheHit,
  hashText,
  readCache,
  taskCacheKey,
  writeCache,
} from "./cache.ts";
import { exportedCopyFiles } from "./exported-copies.ts";
import { policyModel } from "./model.ts";
import {
  DEFAULT_OWNERSHIP_MANIFEST_PATH,
  planOwnership,
  pruneStaleOutputs,
  readOwnershipManifest,
  writeOwnershipManifest,
} from "./ownership.ts";
import { orderPlugins } from "./plugin.ts";
import { assertProjectRelativePath } from "./staged.ts";

export type GenerateOutcome = "created" | "updated" | "unchanged" | "planned";

export type GeneratedFile = {
  readonly path: string;
  readonly plugin: string;
  readonly outcome: GenerateOutcome;
  /** Bytes the file holds after this run. */
  readonly bytes: number;
  /** `bytes` minus the bytes on disk before; `bytes` for a new file. */
  readonly delta: number;
};

export type GenerateSummary = {
  readonly created: number;
  readonly updated: number;
  readonly unchanged: number;
  readonly planned: number;
  /** Files whose emit and write were skipped because the cache matched. */
  readonly skipped: number;
};

export type GenerateRun = {
  readonly model: PolicyModel;
  readonly files: readonly GeneratedFile[];
  readonly summary: GenerateSummary;
  /** Stale outputs previously owned by selected plugins. */
  readonly stale: readonly StaleOutput[];
  /** `+`, `-` and `~` rows for files that would change or are stale. */
  readonly diff: string;
  /** Lines from plugins, printed after the Generated line. */
  readonly notes: readonly string[];
  readonly code: 0 | 1;
};

type Phase = "before" | "after";

type StagedEmittedFile = {
  readonly plugin: string;
  readonly task: string;
  readonly phase: Phase;
  readonly path: string;
  readonly contents: string;
  readonly skipped: boolean;
};

type PendingCacheWrite = {
  readonly key: string;
  readonly files: readonly {
    readonly path: string;
    readonly hash: string;
    readonly plugin: string;
  }[];
  readonly notes: readonly string[];
};

function partsOf(produced: PluginEmit): {
  readonly files: readonly EmittedFile[];
  readonly notes: readonly string[];
} {
  return { files: produced, notes: produced.notes ?? [] };
}

/** Stderr rows after the Generated line. A cache hit is not Unchanged. */
export function receiptRows(summary: GenerateSummary): readonly string[] {
  const rows: string[] = [];
  if (summary.unchanged > 0) {
    rows.push(`Unchanged ${String(summary.unchanged)}`);
  }
  if (summary.skipped > 0) {
    rows.push(`Skipped (cache) ${String(summary.skipped)}`);
  }
  return rows;
}

function bytesOnDisk(abs: string): number {
  try {
    const info = statSync(abs);
    return info.isFile() ? info.size : 0;
  } catch {
    return 0;
  }
}

function sizeOf(file: GeneratedFile): string {
  const sign = file.delta >= 0 ? "+" : "-";
  return `${sign}${String(Math.abs(file.delta))} bytes, ${String(file.bytes)} total`;
}

function diffOf(
  files: readonly GeneratedFile[],
  stale: readonly StaleOutput[],
): string {
  const rows: string[] = [];
  for (const file of files) {
    switch (file.outcome) {
      case "created":
        rows.push(`+ ${file.path} (${sizeOf(file)})`);
        break;
      case "updated":
        rows.push(`~ ${file.path} (${sizeOf(file)})`);
        break;
      case "planned":
        rows.push(
          `${file.delta === file.bytes ? "+" : "~"} ${file.path} (${sizeOf(file)})`,
        );
        break;
      case "unchanged":
        break;
      default: {
        const never: never = file.outcome;
        return never;
      }
    }
  }
  for (const item of stale) {
    if (item.status === "removable") {
      rows.push(`- ${item.path} (stale, owned by ${item.plugin})`);
    }
  }
  return rows.join("\n");
}

function staleNotes(
  stale: readonly StaleOutput[],
  prune: boolean,
): readonly string[] {
  return stale.map((item) => {
    if (item.status === "preserved") {
      return `stale output ${item.path} (owned by ${item.plugin}) kept: ${item.reason}`;
    }
    return prune
      ? `removed stale output ${item.path} (owned by ${item.plugin})`
      : `stale output ${item.path} (owned by ${item.plugin}) can be removed`;
  });
}

/**
 * Only the local task cache sees this string. A change of property order costs
 * a miss, but avoids sorting and copying every grant on every run.
 */
function modelCacheText(model: PolicyModel): string {
  try {
    return JSON.stringify(model);
  } catch (error) {
    if (error instanceof TypeError) {
      // Structured cloning also accepts cycles and bigints.
      return canonicalJson(model);
    }
    throw error;
  }
}

function resolvedConfigKey(
  config: PermDockConfig,
  ctx: ProjectContext,
): Record<string, unknown> {
  const folded = withPluginOutputs(config);
  const withoutPlugins = Object.fromEntries(
    Object.entries(folded).filter(([name]) => name !== "plugins"),
  );
  return {
    ...withoutPlugins,
    ...(ctx.schemaDir === undefined ? {} : { _schemaDir: ctx.schemaDir }),
    ...(ctx.supabase === undefined ? {} : { _supabase: ctx.supabase }),
  };
}

export type GenerateInput = {
  readonly cwd: string;
  readonly policy: Policy;
  readonly plugins: readonly PermDockPlugin[];
  readonly config: PermDockConfig;
  readonly ctx: ProjectContext;
  readonly check: boolean;
  readonly dryRun: boolean;
  readonly noCache?: boolean;
  readonly cacheDir?: string;
  readonly concurrency?: number;
  /** `--db-url-stdin`, passed to plugins that read the database. */
  readonly db?: string;
  /** Module URLs recorded while the policy loaded. Part of the cache key. */
  readonly importGraph?: readonly string[];
  /**
   * Relative path of the portable ownership manifest, or `false` to disable.
   * Defaults to `.permdock/generate-manifest.json`.
   */
  readonly ownershipManifest?: string | false;
  /**
   * When `true` in write mode, remove stale outputs whose on-disk hash still
   * matches the ownership manifest and that are neither migrations nor
   * scaffolds.
   */
  readonly prune?: boolean;
};

/**
 * Plans and emits every plugin in memory before the first write. Downstream
 * tasks receive a staged view of earlier tasks' files in write, dry-run, check
 * and watch modes. Preflights every path and owner before writing, so a late
 * failure or conflict leaves project files and the ownership manifest
 * untouched.
 */
export function runGenerate(input: GenerateInput): Promise<GenerateRun> {
  return withSqlMemo(
    input.noCache === true
      ? {}
      : { cacheDir: cacheDirectory(input.cwd, input.cacheDir) },
    () => generateRun(input),
  );
}

async function generateRun(input: GenerateInput): Promise<GenerateRun> {
  const model = policyModel(input.policy);
  let modelJson: string | undefined;
  const plugins = orderPlugins(input.plugins);
  const write = input.check !== true && input.dryRun !== true;
  const useCache = input.noCache !== true && write;
  const directory = cacheDirectory(input.cwd, input.cacheDir);
  const resolvedConfig = resolvedConfigKey(input.config, input.ctx);

  const declared = new Map<string, PluginInputs>();
  const plannedTasks = new Map<string, readonly PluginTask[]>();
  for (const plugin of plugins) {
    declared.set(plugin.name, await plugin.inputs(input.ctx));
    plannedTasks.set(plugin.name, await plugin.plan(model, input.ctx));
  }

  const staged = new Map<string, string>();
  const emitted: StagedEmittedFile[] = [];
  const notes: string[] = [];
  const pendingCacheWrites: PendingCacheWrite[] = [];

  const runTask = async (
    plugin: PermDockPlugin,
    task: PluginTask,
    phase: Phase,
  ): Promise<void> => {
    const pluginInputs = declared.get(plugin.name) ?? {
      files: [],
      options: undefined,
    };
    const bypassCache =
      !useCache ||
      input.db !== undefined ||
      pluginInputs.readsDatabase === true ||
      task.readsDatabase === true;
    const key = bypassCache
      ? undefined
      : taskCacheKey({
          cwd: input.cwd,
          plugin: {
            name: plugin.name,
            version: plugin.version,
            apiVersion: plugin.apiVersion,
          },
          task,
          inputFiles: pluginInputs.files,
          options: pluginInputs.options,
          resolvedConfig,
          modelJson: (modelJson ??= modelCacheText(model)),
          importGraph: input.importGraph ?? [],
          upstream: new Map(staged),
        });

    if (key !== undefined) {
      const cached = readCache(directory, key);
      if (cached !== undefined && cacheHit(input.cwd, cached)) {
        for (const cachedFile of cached.files) {
          const normalized = assertProjectRelativePath(
            input.cwd,
            cachedFile.path,
            plugin.name,
          );
          const contents = readFileSync(resolve(input.cwd, normalized), "utf8");
          staged.set(normalized, contents);
          emitted.push({
            plugin: cachedFile.plugin,
            task: task.id,
            phase,
            path: normalized,
            contents,
            skipped: true,
          });
        }
        if (cached.notes !== undefined) {
          notes.push(...cached.notes);
        }
        return;
      }
    }

    const produced = partsOf(
      await plugin.emit(task, model, {
        cwd: input.cwd,
        config: input.config,
        policy: input.policy,
        staged: new Map(staged),
        ...(input.db === undefined ? {} : { db: input.db }),
      }),
    );
    const taskFiles: {
      readonly path: string;
      readonly hash: string;
      readonly plugin: string;
    }[] = [];
    for (const file of produced.files) {
      const normalized = assertProjectRelativePath(
        input.cwd,
        file.path,
        plugin.name,
      );
      staged.set(normalized, file.contents);
      emitted.push({
        plugin: plugin.name,
        task: task.id,
        phase,
        path: normalized,
        contents: file.contents,
        skipped: false,
      });
      taskFiles.push({
        path: normalized,
        hash: hashText(file.contents),
        plugin: plugin.name,
      });
    }
    notes.push(...produced.notes);
    if (key !== undefined) {
      pendingCacheWrites.push({ key, files: taskFiles, notes: produced.notes });
    }
  };

  // Phase 1: run all `before` tasks in plugin topological order, updating the
  // in-memory staged view as each task completes.
  for (const plugin of plugins) {
    for (const task of plannedTasks.get(plugin.name) ?? []) {
      if (task.after !== true) {
        await runTask(plugin, task, "before");
      }
    }
  }

  for (const plugin of plugins) {
    for (const file of (await plugin.seeds?.(model, input.ctx)) ?? []) {
      const normalized = assertProjectRelativePath(
        input.cwd,
        file.path,
        plugin.name,
      );
      staged.set(normalized, file.contents);
      emitted.push({
        plugin: plugin.name,
        task: "seeds",
        phase: "before",
        path: normalized,
        contents: file.contents,
        skipped: false,
      });
    }
    const doctorCtx =
      input.ctx.config === undefined
        ? { ...input.ctx, config: input.config }
        : input.ctx;
    for (const finding of (await plugin.doctor?.(model, doctorCtx)) ?? []) {
      notes.push(`${finding.code} ${finding.severity}: ${finding.message}`);
    }
  }

  const copies = await exportedCopyFiles(input.cwd, input.config, emitted);
  for (const file of copies.files) {
    const normalized = assertProjectRelativePath(
      input.cwd,
      file.path,
      file.plugin,
    );
    staged.set(normalized, file.contents);
    emitted.push({
      plugin: file.plugin,
      task: "exported-copies",
      phase: "before",
      path: normalized,
      contents: file.contents,
      skipped: false,
    });
  }
  notes.push(...copies.notes);

  // Phase 2: run all `after` tasks with the complete in-memory staged view,
  // identically in write, dry-run, check and watch modes.
  for (const plugin of plugins) {
    for (const task of plannedTasks.get(plugin.name) ?? []) {
      if (task.after === true) {
        await runTask(plugin, task, "after");
      }
    }
  }

  // Preflight every emitted path and owner before touching disk or manifests.
  const preflighted = preflightFiles(input.cwd, emitted);

  const manifestPath =
    input.ownershipManifest === false
      ? undefined
      : (input.ownershipManifest ?? DEFAULT_OWNERSHIP_MANIFEST_PATH);
  const previousManifest =
    manifestPath === undefined
      ? undefined
      : readOwnershipManifest(input.cwd, manifestPath);
  const selectedOwners = new Set(plugins.map((plugin) => plugin.name));
  const shouldPrune = write && input.prune === true;
  const ownership = planOwnership({
    cwd: input.cwd,
    previous: previousManifest,
    emitted: preflighted,
    selectedOwners,
    prune: shouldPrune,
  });

  // Apply writes atomically (or plan in check / dry-run mode).
  const { files, summary } = applyEmitted(input, preflighted, write);

  if (write) {
    if (shouldPrune) {
      pruneStaleOutputs(input.cwd, ownership.stale);
    }
    if (
      manifestPath !== undefined &&
      (previousManifest !== undefined || ownership.next.files.length > 0)
    ) {
      writeOwnershipManifest(input.cwd, ownership.next, manifestPath);
    }
    if (useCache) {
      for (const entry of pendingCacheWrites) {
        writeCache(directory, entry.key, entry.files, entry.notes);
      }
    }
  }

  const allNotes = [...notes, ...staleNotes(ownership.stale, shouldPrune)];
  const hasRemovableStale = ownership.stale.some(
    (item) => item.status === "removable",
  );
  const drifted =
    summary.created + summary.updated + summary.planned > 0 ||
    hasRemovableStale;

  return {
    model,
    files,
    summary,
    stale: ownership.stale,
    diff: diffOf(files, ownership.stale),
    notes: allNotes,
    code: input.check === true && drifted ? 1 : 0,
  };
}

/**
 * Plans `emitted`, and writes non-skipped files atomically when `write` is
 * true.
 */
function applyEmitted(
  input: GenerateInput,
  emitted: readonly StagedEmittedFile[],
  write: boolean,
): {
  readonly files: readonly GeneratedFile[];
  readonly summary: GenerateSummary;
} {
  const toWrite = emitted.filter((item) => !item.skipped);
  const bodies = toWrite.map((item) => ({
    path: item.path,
    text: item.contents,
  }));
  const before = new Map<string, number>(
    emitted.map((item) => [
      item.path,
      bytesOnDisk(resolve(input.cwd, item.path)),
    ]),
  );
  const appliedList = write
    ? applyFiles(input.cwd, bodies)
    : planFiles(input.cwd, bodies);
  const outcomeByPath = new Map(
    appliedList.map((file) => [file.path, file.outcome]),
  );

  const summary = {
    created: 0,
    updated: 0,
    unchanged: 0,
    planned: 0,
    skipped: 0,
  };

  const files: GeneratedFile[] = emitted.map((item) => {
    const bytes = Buffer.byteLength(item.contents);
    if (item.skipped) {
      summary.skipped += 1;
      return {
        path: item.path,
        plugin: item.plugin,
        outcome: "unchanged",
        bytes,
        delta: 0,
      };
    }
    const rawOutcome = outcomeByPath.get(item.path) ?? "unchanged";
    const outcome: GenerateOutcome =
      input.dryRun === true && rawOutcome !== "unchanged"
        ? "planned"
        : rawOutcome;
    summary[outcome] += 1;
    return {
      path: item.path,
      plugin: item.plugin,
      outcome,
      bytes,
      delta: bytes - (before.get(item.path) ?? 0),
    };
  });

  return { files, summary };
}

export type EmittedPluginFile = {
  readonly plugin: string;
  readonly path: string;
  readonly contents: string;
};

/** Every file the plugins emit for `config`, in memory; nothing is written. */
export async function emitPluginFiles(input: {
  readonly cwd: string;
  readonly policy: Policy;
  readonly plugins: readonly PermDockPlugin[];
  readonly config: PermDockConfig;
  readonly ctx: ProjectContext;
  readonly model?: PolicyModel;
  readonly db?: string;
  readonly concurrency?: number;
  readonly staged?: StagedFiles;
  /**
   * `before`: the tasks without `after`, with the seeds, doctor findings and
   * exported copies; `after`: only the tasks with `after`. Default: both phases
   * with the `before` outputs staged into `after`.
   */
  readonly phase?: "before" | "after";
}): Promise<{
  readonly emitted: EmittedPluginFile[];
  readonly notes: string[];
}> {
  const model = input.model ?? policyModel(input.policy);
  const plugins = orderPlugins(input.plugins);
  const staged = new Map<string, string>(input.staged ?? []);
  const emitted: StagedEmittedFile[] = [];
  const notes: string[] = [];

  const runPhase = async (phase: Phase): Promise<void> => {
    for (const plugin of plugins) {
      for (const task of await plugin.plan(model, input.ctx)) {
        if ((phase === "after") !== (task.after === true)) {
          continue;
        }
        const produced = partsOf(
          await plugin.emit(task, model, {
            cwd: input.cwd,
            config: input.config,
            policy: input.policy,
            staged: new Map(staged),
            ...(input.db === undefined ? {} : { db: input.db }),
          }),
        );
        for (const file of produced.files) {
          const normalized = assertProjectRelativePath(
            input.cwd,
            file.path,
            plugin.name,
          );
          staged.set(normalized, file.contents);
          emitted.push({
            plugin: plugin.name,
            task: task.id,
            phase,
            path: normalized,
            contents: file.contents,
            skipped: false,
          });
        }
        notes.push(...produced.notes);
      }
    }
  };

  if (input.phase !== "after") {
    await runPhase("before");
    for (const plugin of plugins) {
      for (const file of (await plugin.seeds?.(model, input.ctx)) ?? []) {
        const normalized = assertProjectRelativePath(
          input.cwd,
          file.path,
          plugin.name,
        );
        staged.set(normalized, file.contents);
        emitted.push({
          plugin: plugin.name,
          task: "seeds",
          phase: "before",
          path: normalized,
          contents: file.contents,
          skipped: false,
        });
      }
      const doctorCtx =
        input.ctx.config === undefined
          ? { ...input.ctx, config: input.config }
          : input.ctx;
      for (const finding of (await plugin.doctor?.(model, doctorCtx)) ?? []) {
        notes.push(`${finding.code} ${finding.severity}: ${finding.message}`);
      }
    }
    const copies = await exportedCopyFiles(input.cwd, input.config, emitted);
    for (const file of copies.files) {
      const normalized = assertProjectRelativePath(
        input.cwd,
        file.path,
        file.plugin,
      );
      staged.set(normalized, file.contents);
      emitted.push({
        plugin: file.plugin,
        task: "exported-copies",
        phase: "before",
        path: normalized,
        contents: file.contents,
        skipped: false,
      });
    }
    notes.push(...copies.notes);
  }

  if (input.phase !== "before") {
    await runPhase("after");
  }

  const distinct = preflightFiles(input.cwd, emitted);
  return {
    emitted: distinct.map((file) => ({
      plugin: file.plugin,
      path: file.path,
      contents: file.contents,
    })),
    notes,
  };
}

/**
 * Validates every path and owner before anything is written:
 *
 * - Rejects paths escaping `cwd`.
 * - Rejects duplicate paths across phases (`before` vs `after`).
 * - Rejects duplicate paths owned by different plugins.
 * - Within the same plugin and phase, keeps the first when bytes are identical
 *   (such as `supabase()`'s split `hook` part and its `hook` task) and rejects
 *   different bytes.
 */
function preflightFiles(
  cwd: string,
  emitted: readonly StagedEmittedFile[],
): StagedEmittedFile[] {
  const byPath = new Map<string, StagedEmittedFile>();
  for (const file of emitted) {
    const key = assertProjectRelativePath(cwd, file.path, file.plugin);
    const normalizedFile: StagedEmittedFile =
      key === file.path ? file : { ...file, path: key };
    const earlier = byPath.get(key);
    if (earlier === undefined) {
      byPath.set(key, normalizedFile);
      continue;
    }
    if (earlier.phase !== normalizedFile.phase) {
      throw new CliError(
        "usage",
        `${earlier.plugin} and ${normalizedFile.plugin} both write ${normalizedFile.path} across phases; give one of them another out`,
        { code: "config_invalid" },
      );
    }
    if (earlier.plugin !== normalizedFile.plugin) {
      throw new CliError(
        "usage",
        `${earlier.plugin} and ${normalizedFile.plugin} both write ${normalizedFile.path}; give one of them another out`,
        { code: "config_invalid" },
      );
    }
    if (earlier.contents !== normalizedFile.contents) {
      throw new CliError(
        "usage",
        `${earlier.plugin} and ${normalizedFile.plugin} both write ${normalizedFile.path} with different contents; give one of them another out`,
        { code: "config_invalid" },
      );
    }
  }
  return [...byPath.values()];
}
