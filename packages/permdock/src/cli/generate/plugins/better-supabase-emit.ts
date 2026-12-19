import type { PolicyModel } from "../model.ts";
import type { BridgeColumn, BridgeSchema } from "./better-supabase-schema.ts";
import type {
  BridgeResourceMapping,
  BridgeValidationResult,
  ResolvedMappedResource,
  ResolvedRpcBinding,
} from "./better-supabase-validate.ts";

import { validateBetterSupabaseSchema } from "./better-supabase-validate.ts";

export const DEFAULT_BETTER_SUPABASE_OUT =
  "permdock-better-supabase.generated.ts";

const RESERVED_DATABASE_TYPES = "database.types.ts";

export type EmitBetterSupabaseOptions = {
  /** Output file path relative to project root. Never `database.types.ts`. */
  readonly out?: string;
  /** Optional type-only import path for `database.types.ts`. */
  readonly databaseTypesImport?: string;
  /** Resource -> table and binding -> RPC mappings. */
  readonly mapping?: BridgeResourceMapping;
};

export type EmitBetterSupabaseResult = {
  readonly path: string;
  readonly contents: string;
  readonly validation: BridgeValidationResult;
};

function normalizePath(value: string): string {
  return value.replaceAll("\\", "/").replace(/^\.\//u, "");
}

/**
 * Ensures `database.types.ts` stays owned by the existing generator (single
 * owner per artifact).
 */
export function assertNotDatabaseTypesOwner(
  out: string,
  databaseTypesOutput?: string,
): void {
  const normalized = normalizePath(out);
  const reserved =
    databaseTypesOutput === undefined
      ? undefined
      : normalizePath(databaseTypesOutput);
  if (
    normalized === RESERVED_DATABASE_TYPES ||
    normalized.endsWith(`/${RESERVED_DATABASE_TYPES}`) ||
    (reserved !== undefined && normalized === reserved)
  ) {
    throw new Error(
      `PermDock betterSupabase bridge: output path '${out}' collides with '${reserved ?? RESERVED_DATABASE_TYPES}', which is owned by the existing database types generator.`,
    );
  }
}

function toPascalCase(value: string): string {
  return value
    .split(/[^a-zA-Z0-9]+/u)
    .filter((part) => part.length > 0)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join("");
}

function quoteKey(key: string): string {
  return /^[a-zA-Z_$][a-zA-Z0-9_$]*$/u.test(key) ? key : JSON.stringify(key);
}

function columnTsType(
  col: BridgeColumn,
  databaseRow: string | undefined,
): string {
  if (databaseRow !== undefined && col.json && col.tsType === "unknown") {
    return `${databaseRow}[${JSON.stringify(col.db)}]`;
  }
  return col.nullable ? `${col.tsType} | null` : col.tsType;
}

function renderRowProjection(
  entry: ResolvedMappedResource,
  useDatabase: boolean,
): string {
  const typeName = `${toPascalCase(entry.resource.name)}RowProjection`;
  const schema = `BridgeDatabase[${JSON.stringify(entry.table.schema)}]`;
  const row = useDatabase
    ? `(${schema}["Tables"] & ${schema}["Views"])[${JSON.stringify(entry.table.name)}]["Row"]`
    : undefined;
  const lines = entry.table.columns.map(
    (col) => `  readonly ${quoteKey(col.app)}: ${columnTsType(col, row)};`,
  );
  return `export type ${typeName} = {\n${lines.join("\n")}\n};`;
}

function renderColumnMap(entry: ResolvedMappedResource): string {
  const appToDb = entry.table.columns
    .map((col) => `      ${quoteKey(col.app)}: ${JSON.stringify(col.db)},`)
    .join("\n");
  const dbToApp = entry.table.columns
    .map((col) => `      ${quoteKey(col.db)}: ${JSON.stringify(col.app)},`)
    .join("\n");
  return [
    `  ${quoteKey(entry.resource.name)}: {`,
    `    table: ${JSON.stringify(entry.table.qualified)},`,
    `    casing: ${JSON.stringify(entry.table.casing)},`,
    `    columns: {`,
    appToDb,
    `    },`,
    `    dbToApp: {`,
    dbToApp,
    `    },`,
    `  },`,
  ].join("\n");
}

function renderRpcTypeEntry(rpc: ResolvedRpcBinding): string {
  const variants = rpc.overloads.map((fn) => {
    const argsLines = fn.args.map(
      (arg) =>
        `      readonly ${quoteKey(arg.name)}${arg.optional ? "?" : ""}: ${arg.tsType};`,
    );
    const argsType =
      argsLines.length === 0
        ? "Readonly<Record<string, never>>"
        : `{\n${argsLines.join("\n")}\n    }`;
    const returnsType = fn.returnsSet
      ? `readonly (${fn.returns})[]`
      : fn.returns;
    return [
      `  {`,
      `    readonly schema: ${JSON.stringify(fn.schema)};`,
      `    readonly name: ${JSON.stringify(fn.name)};`,
      `    readonly args: ${argsType};`,
      `    readonly returns: ${returnsType};`,
      `    readonly returnsSet: ${String(fn.returnsSet)};`,
      `    readonly volatility: ${JSON.stringify(fn.volatility)};`,
      `  }`,
    ].join("\n");
  });
  return `  readonly ${quoteKey(rpc.key)}: ${variants.join(" | ")};`;
}

function renderRpcRuntimeEntry(rpc: ResolvedRpcBinding): string {
  const [primary] = rpc.overloads;
  if (primary === undefined) {
    return "";
  }
  const argNames = primary.args
    .map((arg) => JSON.stringify(arg.name))
    .join(", ");
  return [
    `  ${quoteKey(rpc.key)}: {`,
    `    schema: ${JSON.stringify(primary.schema)},`,
    `    name: ${JSON.stringify(primary.name)},`,
    `    qualified: ${JSON.stringify(primary.qualified)},`,
    `    args: [${argNames}],`,
    `    returnsSet: ${String(primary.returnsSet)},`,
    `    overloads: ${String(rpc.overloads.length)},`,
    `  },`,
  ].join("\n");
}

/**
 * Pure, deterministic emitter for PermDock's better-supabase bridge artifact:
 * type-only row projections, app-to-database column mappings, and typed
 * helper/RPC bindings.
 */
export function emitBetterSupabaseBridge(
  model: PolicyModel,
  schema: BridgeSchema,
  options: EmitBetterSupabaseOptions = {},
): EmitBetterSupabaseResult {
  const out = normalizePath(options.out ?? DEFAULT_BETTER_SUPABASE_OUT);
  assertNotDatabaseTypesOwner(out, schema.databaseTypesOutput);

  const validation = validateBetterSupabaseSchema(
    model,
    schema,
    options.mapping,
  );

  const sections: string[] = [
    `// Generated by PermDock betterSupabase bridge (source: ${schema.source}). Do not edit by hand.`,
  ];

  if (options.databaseTypesImport !== undefined) {
    sections.push(
      `import type { Database } from ${JSON.stringify(options.databaseTypesImport)};`,
      `export type BridgeDatabase = Database;`,
    );
  }

  for (const resource of validation.resources) {
    sections.push(
      renderRowProjection(resource, options.databaseTypesImport !== undefined),
    );
  }

  const mappedRowsBody =
    validation.resources.length === 0
      ? ""
      : `\n${validation.resources
          .map(
            (entry) =>
              `  readonly ${quoteKey(entry.resource.name)}: ${toPascalCase(entry.resource.name)}RowProjection;`,
          )
          .join("\n")}\n`;
  sections.push(`export type MappedResourceRows = {${mappedRowsBody}};`);

  const mapsBody =
    validation.resources.length === 0
      ? ""
      : `\n${validation.resources.map(renderColumnMap).join("\n")}\n`;
  sections.push(
    `export const resourceColumnMaps = {${mapsBody}} as const;\nexport type ResourceColumnMaps = typeof resourceColumnMaps;`,
  );

  const rpcTypesBody =
    validation.rpcs.length === 0
      ? ""
      : `\n${validation.rpcs.map(renderRpcTypeEntry).join("\n")}\n`;
  sections.push(`export type BetterSupabaseRpcBindings = {${rpcTypesBody}};`);

  const rpcRuntimeBody =
    validation.rpcs.length === 0
      ? ""
      : `\n${validation.rpcs.map(renderRpcRuntimeEntry).join("\n")}\n`;
  sections.push(
    `export const rpcBindings = {${rpcRuntimeBody}} as const;\nexport type RpcBindings = typeof rpcBindings;`,
  );

  return { path: out, contents: `${sections.join("\n\n")}\n`, validation };
}
