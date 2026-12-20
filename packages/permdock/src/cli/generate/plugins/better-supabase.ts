import type { Policy } from "../../../core/policy-types.ts";
import type { PermDockConfig } from "../../types.ts";
import type { PolicyModel } from "../model.ts";
import type {
  PermDockPlugin,
  PluginFinding,
  PluginInputs,
  PluginTask,
} from "../plugin.ts";
import type {
  BetterSupabaseGeneratedFile,
  BetterSupabaseGeneratorInput,
  BetterSupabaseGenerator,
  BetterSupabaseSnapshot,
  BridgeCasing,
  BridgeSchema,
  PostgrestGeneratorMetadata,
  PostgrestTypegenLoader,
} from "./better-supabase-schema.ts";
import type {
  BridgeDiagnostic,
  BridgeResourceMapping,
} from "./better-supabase-validate.ts";

import { policyModel } from "../model.ts";
import { definePlugin, noted, schemaInputs } from "../plugin.ts";
import {
  assertNotDatabaseTypesOwner,
  DEFAULT_BETTER_SUPABASE_OUT,
  emitBetterSupabaseBridge,
} from "./better-supabase-emit.ts";
import {
  loadLivePostgrestMetadata,
  normalizeSchemaInput,
  readSchemaFile,
} from "./better-supabase-schema.ts";
import { validateBetterSupabaseSchema } from "./better-supabase-validate.ts";
import { pluginVersion } from "./version.ts";

export type {
  BetterSupabaseGeneratedFile,
  BetterSupabaseGeneratorColumn,
  BetterSupabaseGeneratorConfigView,
  BetterSupabaseGeneratorFunction,
  BetterSupabaseGeneratorFunctionArg,
  BetterSupabaseGeneratorInput,
  BetterSupabaseGeneratorModel,
  BetterSupabaseGeneratorModule,
  BetterSupabaseGeneratorProvenance,
  BetterSupabaseGeneratorTable,
  BetterSupabaseGenerator,
  BetterSupabaseSnapshot,
  BridgeCasing,
  BridgeColumn,
  BridgeEnum,
  BridgeFunction,
  BridgeFunctionArg,
  BridgeSchema,
  BridgeSourceKind,
  BridgeTable,
  PostgrestColumn,
  PostgrestFunction,
  PostgrestFunctionArg,
  PostgrestGeneratorMetadata,
  PostgrestTable,
  PostgrestType,
  PostgrestTypegenLoader,
} from "./better-supabase-schema.ts";
export type {
  BridgeDiagnostic,
  BridgeDiagnosticCode,
  BridgeResourceMapping,
  BridgeValidationResult,
  ResolvedMappedResource,
  ResolvedRpcBinding,
} from "./better-supabase-validate.ts";
export type {
  EmitBetterSupabaseOptions,
  EmitBetterSupabaseResult,
} from "./better-supabase-emit.ts";
export {
  assertNotDatabaseTypesOwner,
  DEFAULT_BETTER_SUPABASE_OUT,
  emitBetterSupabaseBridge,
} from "./better-supabase-emit.ts";
export {
  columnAppName,
  loadLivePostgrestMetadata,
  normalizeSchemaInput,
  pgTypeToTsType,
  readSchemaFile,
  toCamelCase,
} from "./better-supabase-schema.ts";
export { validateBetterSupabaseSchema } from "./better-supabase-validate.ts";

export type BetterSupabasePluginOptions = {
  /** Path to `permdock.manifest.json`. */
  readonly manifest?: string;
  /** Output path for the generated bridge file. Never `database.types.ts`. */
  readonly out?: string;
  /**
   * Path to a versioned better-supabase v3 snapshot JSON file, or inline
   * snapshot.
   */
  readonly snapshot?: string | BetterSupabaseSnapshot;
  /**
   * Path to a standalone PostgREST `GeneratorMetadata` JSON file, or inline
   * metadata.
   */
  readonly metadata?: string | PostgrestGeneratorMetadata;
  /** Live database introspection via optional `@supabase/postgrest-typegen`. */
  readonly live?:
    | boolean
    | {
        readonly dbUrl?: string;
        readonly schemas?: readonly string[];
        readonly loader?: PostgrestTypegenLoader;
      };
  /** Row casing for snapshot/metadata inputs. Defaults to `"snake"`. */
  readonly casing?: BridgeCasing;
  /** Optional type-only import specifier for `database.types.ts`. */
  readonly databaseTypesImport?: string;
  /** Explicit resource -> `schema.table` mappings (falls back to `rls.tables`). */
  readonly tables?: Readonly<Record<string, string>>;
  /** Explicit binding -> `schema.function` RPC mappings. */
  readonly functions?: Readonly<Record<string, string>>;
  /** Fail emit when validation reports an error diagnostic. */
  readonly strict?: boolean;
};

export type BetterSupabaseGeneratorOptions = {
  /** Compiled `PolicyModel` or runtime `Policy`. */
  readonly policy: Policy | PolicyModel;
  /** Output path relative to project root. Never `database.types.ts`. */
  readonly out?: string;
  /** Optional type-only import specifier for `database.types.ts`. */
  readonly databaseTypesImport?: string;
  /** Resource -> table and binding -> RPC mappings. */
  readonly mapping?: BridgeResourceMapping;
  /** Fail `generate()` when validation reports an error diagnostic. */
  readonly strict?: boolean;
  /** Optional callback receiving validation diagnostics from each run. */
  readonly onDiagnostics?: (diagnostics: readonly BridgeDiagnostic[]) => void;
};

function isPolicyModel(value: Policy | PolicyModel): value is PolicyModel {
  return "v" in value && value.v === 1 && Array.isArray(value.resources);
}

function hasSchemaSource(options: BetterSupabasePluginOptions): boolean {
  return (
    options.snapshot !== undefined ||
    options.metadata !== undefined ||
    (options.live !== undefined && options.live !== false)
  );
}

function formatDiagnosticNote(diagnostic: BridgeDiagnostic): string {
  return `[${diagnostic.code}] (${diagnostic.severity}) ${diagnostic.message}`;
}

type RlsTablesConfig = NonNullable<PermDockConfig["rls"]>["tables"];

function tablesFromConfig(
  configTables: RlsTablesConfig,
): Record<string, string> {
  const result: Record<string, string> = {};
  if (configTables === undefined) {
    return result;
  }
  for (const [resource, value] of Object.entries(configTables)) {
    if (typeof value === "string") {
      result[resource] = value;
    } else if (
      value !== null &&
      typeof value === "object" &&
      "table" in value &&
      typeof value.table === "string"
    ) {
      result[resource] = value.table;
    }
  }
  return result;
}

/**
 * Resolves the table and RPC mappings shared by `betterSupabase()` emission and
 * `doctor` validation, merging `config.rls.tables` under explicit plugin
 * `options.tables`.
 */
function resolveBridgeMapping(
  config: PermDockConfig | undefined,
  options: BetterSupabasePluginOptions,
): BridgeResourceMapping {
  const mergedTables = {
    ...tablesFromConfig(config?.rls?.tables),
    ...options.tables,
  };
  return {
    ...(Object.keys(mergedTables).length === 0 ? {} : { tables: mergedTables }),
    ...(options.functions === undefined
      ? {}
      : { functions: options.functions }),
  };
}

async function resolvePluginSchema(
  cwd: string,
  options: BetterSupabasePluginOptions,
  db?: string,
): Promise<BridgeSchema | undefined> {
  const casing = options.casing ?? "snake";
  if (options.snapshot !== undefined) {
    return typeof options.snapshot === "string"
      ? readSchemaFile(cwd, options.snapshot, { casing })
      : normalizeSchemaInput(options.snapshot, { casing });
  }
  if (options.metadata !== undefined) {
    return typeof options.metadata === "string"
      ? readSchemaFile(cwd, options.metadata, { casing })
      : normalizeSchemaInput(options.metadata, { casing });
  }
  if (options.live !== undefined && options.live !== false) {
    const liveConfig = options.live === true ? {} : options.live;
    const dbUrl = liveConfig.dbUrl ?? db;
    if (dbUrl === undefined) {
      throw new Error(
        "PermDock betterSupabase bridge: live introspection requires `live.dbUrl` or `--db-url-stdin`.",
      );
    }
    const metadata = await loadLivePostgrestMetadata({
      dbUrl,
      ...(liveConfig.schemas === undefined
        ? {}
        : { schemas: liveConfig.schemas }),
      ...(liveConfig.loader === undefined ? {} : { loader: liveConfig.loader }),
    });
    return metadata;
  }
  return undefined;
}

/**
 * PermDock-owned better-supabase bridge plugin for `permdock generate`.
 * Consumes a versioned BSB snapshot, standalone PostgREST `GeneratorMetadata`,
 * or live introspection via optional `@supabase/postgrest-typegen`, validates
 * mapped policy resources against the database schema, and emits deterministic
 * type-only row projections, column mappings, and RPC bindings.
 */
export function betterSupabase(
  options: BetterSupabasePluginOptions = {},
): PermDockPlugin {
  if (options.out !== undefined) {
    assertNotDatabaseTypesOwner(options.out);
  }
  const out = options.out ?? DEFAULT_BETTER_SUPABASE_OUT;
  const active = hasSchemaSource(options) || options.out !== undefined;

  return definePlugin({
    name: "betterSupabase",
    version: pluginVersion(),
    after: ["supabase", "supabaseHook"],
    inputs: (ctx): PluginInputs => {
      const base = schemaInputs(ctx, options);
      const extraFiles: string[] = [];
      if (typeof options.snapshot === "string") {
        extraFiles.push(options.snapshot);
      }
      if (typeof options.metadata === "string") {
        extraFiles.push(options.metadata);
      }
      return {
        files: [...base.files, ...extraFiles],
        options: base.options,
        ...(options.live !== undefined && options.live !== false
          ? { readsDatabase: true }
          : {}),
      };
    },
    plan: (): readonly PluginTask[] => {
      if (!active) {
        return [];
      }
      const taskInputs: string[] = [];
      if (typeof options.snapshot === "string") {
        taskInputs.push(options.snapshot);
      }
      if (typeof options.metadata === "string") {
        taskInputs.push(options.metadata);
      }
      return [
        {
          id: "bridge",
          out,
          after: true,
          ...(taskInputs.length === 0 ? {} : { inputs: taskInputs }),
          ...(options.live !== undefined && options.live !== false
            ? { readsDatabase: true }
            : {}),
        },
      ];
    },
    emit: async (task, model, source) => {
      if (!active || task.id !== "bridge") {
        return [];
      }
      const cwd = source?.cwd ?? process.cwd();
      const schema = await resolvePluginSchema(cwd, options, source?.db);
      if (schema === undefined) {
        return [];
      }
      const mapping = resolveBridgeMapping(source?.config, options);
      const result = emitBetterSupabaseBridge(model, schema, {
        out: task.out,
        ...(options.databaseTypesImport === undefined
          ? {}
          : { databaseTypesImport: options.databaseTypesImport }),
        mapping,
      });
      const errors = result.validation.diagnostics.filter(
        (d) => d.severity === "error",
      );
      if (options.strict === true && errors.length > 0) {
        throw new Error(
          `PermDock betterSupabase bridge failed validation:\n${errors.map(formatDiagnosticNote).join("\n")}`,
        );
      }
      return noted(
        [{ path: result.path, contents: result.contents }],
        result.validation.diagnostics.map(formatDiagnosticNote),
      );
    },
    doctor: async (model, ctx): Promise<readonly PluginFinding[]> => {
      if (options.snapshot === undefined && options.metadata === undefined) {
        return [];
      }
      const schema = await resolvePluginSchema(ctx.cwd, options);
      if (schema === undefined) {
        return [];
      }
      const validation = validateBetterSupabaseSchema(
        model,
        schema,
        resolveBridgeMapping(ctx.config, options),
      );
      return validation.diagnostics.map((d) => ({
        code: d.code,
        severity: d.severity,
        message: d.message,
      }));
    },
  });
}

/**
 * PermDock-owned generator targeting better-supabase's `apiVersion: 3`
 * generator contract. Runs offline and deterministically from `GeneratorInput`
 * using the same single mapper and emitter as the `betterSupabase()` CLI
 * plugin, while keeping `database.types.ts` owned by better-supabase's own
 * generator.
 */
export function betterSupabaseGenerator(
  options: BetterSupabaseGeneratorOptions,
): BetterSupabaseGenerator {
  const out = options.out ?? DEFAULT_BETTER_SUPABASE_OUT;
  assertNotDatabaseTypesOwner(out);
  const model = isPolicyModel(options.policy)
    ? options.policy
    : policyModel(options.policy);

  return Object.freeze({
    apiVersion: 3 as const,
    name: "permdock",
    version: pluginVersion(),
    options: {
      out,
      ...(options.databaseTypesImport === undefined
        ? {}
        : { databaseTypesImport: options.databaseTypesImport }),
      ...(options.mapping === undefined ? {} : { mapping: options.mapping }),
      ...(options.strict === undefined ? {} : { strict: options.strict }),
    },
    pure: true,
    workerSafe: options.onDiagnostics === undefined,
    generate(
      input: BetterSupabaseGeneratorInput,
    ): readonly BetterSupabaseGeneratedFile[] {
      const schema = normalizeSchemaInput(input);
      assertNotDatabaseTypesOwner(out, input.config.databaseTypesOutput);
      const result = emitBetterSupabaseBridge(model, schema, {
        out,
        ...(options.databaseTypesImport === undefined
          ? {}
          : { databaseTypesImport: options.databaseTypesImport }),
        ...(options.mapping === undefined ? {} : { mapping: options.mapping }),
      });
      options.onDiagnostics?.(result.validation.diagnostics);
      const errors = result.validation.diagnostics.filter(
        (d) => d.severity === "error",
      );
      if (options.strict === true && errors.length > 0) {
        throw new Error(
          `PermDock betterSupabase generator failed validation:\n${errors.map(formatDiagnosticNote).join("\n")}`,
        );
      }
      return [{ path: result.path, contents: result.contents }];
    },
  });
}
