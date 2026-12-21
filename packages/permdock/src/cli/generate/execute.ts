import { relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type { ExitCode } from "../core/errors.ts";
import type { GenKind, PermDockConfig } from "../types.ts";
import type { GenerateRun, GenerateSummary } from "./pipeline.ts";
import type { PermDockPlugin } from "./plugin.ts";

import { suggestion } from "../core/args.ts";
import { CliError } from "../core/errors.ts";
import { requirePolicy } from "../project/load.ts";
import { withSqlMemo } from "../sql/memo.ts";
import { cacheDirectory, expandInputPaths } from "./cache.ts";
import { projectContext } from "./context.ts";
import { withImportGraph } from "./import-graph.ts";
import { runGenerate } from "./pipeline.ts";
import {
  definePlugin,
  isPermDockPlugin,
  pluginApiVersionError,
} from "./plugin.ts";
import { pluginVersion } from "./plugins/version.ts";

// Lazy: plugin-only runs need neither the typed emitters nor the budget probes.
const loadGen = () => import("../gen/gen.ts");
const loadRender = () => import("../gen/emit/render.ts");
const loadBudgets = () => import("../budgets/budgets.ts");

export type GenerateRequest = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly policyPath: string | undefined;
  readonly only: readonly string[];
  readonly check: boolean;
  readonly dryRun: boolean;
  readonly noCache: boolean;
  readonly cacheDir?: string;
  readonly concurrency?: number;
  readonly db?: string;
  readonly ownershipManifest?: string | false;
  readonly prune?: boolean;
};

export type GenerateExecution = {
  readonly run: GenerateRun;
  readonly code: ExitCode;
  readonly output: string;
  readonly summary: GenerateSummary;
  /** Absolute paths this cycle wrote, so the watcher can ignore them. */
  readonly written: readonly string[];
  /** Absolute policy, config-import and plugin input files to watch. */
  readonly inputs: readonly string[];
};

function pluginsOf(value: readonly unknown[] | undefined): PermDockPlugin[] {
  if (value === undefined) {
    return [];
  }
  const plugins: PermDockPlugin[] = [];
  for (const item of value) {
    const versionError = pluginApiVersionError(item);
    if (versionError !== undefined) {
      throw new CliError("usage", versionError, { code: "config_invalid" });
    }
    if (!isPermDockPlugin(item)) {
      throw new CliError(
        "usage",
        "plugins must be an array of definePlugin() results",
        { code: "config_invalid" },
      );
    }
    plugins.push(item);
  }
  return plugins;
}

/**
 * Folds `config.gen` into the same plugin task graph as every other generator.
 * `--only` selects it explicitly by name (`gen`) and skips it when another
 * owner (such as `--only rls`) is requested.
 */
async function genConfigPlugin(
  config: PermDockConfig,
  policyPath: string | undefined,
): Promise<PermDockPlugin> {
  const [{ renderKinds, resolveGenConfig }, { FILE_NAMES }] = await Promise.all(
    [loadGen(), loadRender()],
  );
  const { kinds, dir } = resolveGenConfig(config);
  const kindById = new Map<string, GenKind>(kinds.map((kind) => [kind, kind]));
  return definePlugin({
    name: "gen",
    version: pluginVersion(),
    inputs: (ctx) => ({
      files: [
        ...(ctx.schemaDir === undefined ? [] : [ctx.schemaDir]),
        ...(config.operations === undefined ? [] : [config.operations]),
      ],
      options: {
        gen: config.gen,
        ...(policyPath === undefined ? {} : { policyPath }),
      },
    }),
    plan: () =>
      kinds.map((kind) => ({ id: kind, out: `${dir}/${FILE_NAMES[kind]}` })),
    emit: async (task, _model, source) => {
      if (source === undefined) {
        return [];
      }
      const kind = kindById.get(task.id);
      if (kind === undefined) {
        return [];
      }
      const files = await renderKinds({
        cwd: source.cwd,
        config: source.config,
        policy: source.policy,
        policyPath:
          policyPath !== undefined && policyPath !== ""
            ? policyPath
            : (source.config.policy ?? ""),
        kinds: [kind],
        dir,
      });
      return files.map((file) => ({ path: file.rel, contents: file.text }));
    },
  });
}

function selected(
  plugins: readonly PermDockPlugin[],
  only: readonly string[],
): PermDockPlugin[] {
  if (only.length === 0) {
    return [...plugins];
  }
  const names = plugins.map((plugin) => plugin.name);
  for (const name of only) {
    if (!names.includes(name)) {
      throw new CliError(
        "usage",
        `unknown plugin '${name}'.${suggestion(name, names)}`,
        { code: "invalid_value" },
      );
    }
  }
  return plugins.filter((plugin) => only.includes(plugin.name));
}

/**
 * A loaded `file:` URL inside the project, or `undefined` for a dependency or a
 * parent.
 */
export function localInput(cwd: string, url: string): string | undefined {
  if (!url.startsWith("file:")) {
    return undefined;
  }
  const path = fileURLToPath(url);
  const rel = relative(cwd, path);
  if (rel.startsWith("..") || rel.split("/").includes("node_modules")) {
    return undefined;
  }
  return path;
}

/**
 * One generate, including typed modules when `config.gen` is set and selected.
 * Validates the policy and plugins before `runGenerate` writes.
 */
export function executeGenerate(
  input: GenerateRequest,
): Promise<GenerateExecution> {
  // One SQL memo for the plugins and the typed modules, which read the same
  // schema files.
  return withSqlMemo(
    input.noCache
      ? {}
      : { cacheDir: cacheDirectory(input.cwd, input.cacheDir) },
    () => generateOnce(input),
  );
}

async function generateOnce(
  input: GenerateRequest,
): Promise<GenerateExecution> {
  const configured = pluginsOf(input.config.plugins);
  const allPlugins =
    input.config.gen === undefined
      ? configured
      : [...configured, await genConfigPlugin(input.config, input.policyPath)];
  const plugins = selected(allPlugins, input.only);
  const inputs = new Set<string>();
  if (input.policyPath !== undefined && input.policyPath !== "") {
    inputs.add(resolve(input.cwd, input.policyPath));
  }
  const loaded = await withImportGraph(() =>
    requirePolicy(
      input.cwd,
      input.policyPath,
      "generate needs policy in permdock.config.ts or --policy",
    ),
  );
  const project = await projectContext(input.cwd, input.config);
  for (const url of loaded.files) {
    const path = localInput(input.cwd, url);
    if (path !== undefined) {
      inputs.add(path);
    }
  }
  for (const plugin of plugins) {
    const found = await plugin.inputs(project);
    for (const file of expandInputPaths(input.cwd, found.files)) {
      inputs.add(resolve(input.cwd, file));
    }
  }
  const run = await runGenerate({
    cwd: input.cwd,
    policy: loaded.value,
    plugins,
    config: input.config,
    ctx: project,
    check: input.check,
    dryRun: input.dryRun,
    noCache: input.noCache,
    ...(input.cacheDir === undefined ? {} : { cacheDir: input.cacheDir }),
    ...(input.concurrency === undefined
      ? {}
      : { concurrency: input.concurrency }),
    importGraph: loaded.files,
    ...(input.db === undefined ? {} : { db: input.db }),
    ...(input.ownershipManifest === undefined
      ? {}
      : { ownershipManifest: input.ownershipManifest }),
    ...(input.prune === undefined ? {} : { prune: input.prune }),
  });
  const written = run.files.map((file) => resolve(input.cwd, file.path));
  let breaches: string[] = [];
  if (input.check && input.config.budgets !== undefined) {
    const { breachText, budgetBreaches } = await loadBudgets();
    breaches = budgetBreaches(loaded.value, input.config).map(breachText);
  }
  const code: ExitCode = run.code === 0 && breaches.length > 0 ? 1 : run.code;
  return {
    run,
    code,
    output: [
      input.check || input.dryRun ? run.diff : "",
      ...breaches,
      ...run.notes,
    ]
      .filter((part) => part !== "")
      .join("\n"),
    summary: run.summary,
    written,
    inputs: [...inputs],
  };
}
