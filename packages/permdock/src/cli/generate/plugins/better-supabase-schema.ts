import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { isRecord } from "../../../core/compact.ts";

/** Supported casing modes matching better-supabase's `Casing`. */
export type BridgeCasing = "snake" | "camel";

/** Where the schema metadata came from. */
export type BridgeSourceKind = "live" | "snapshot" | "metadata";

/** Structural view of better-supabase's `apiVersion: 3` `GeneratorProvenance`. */
export type BetterSupabaseGeneratorProvenance = {
  readonly source: BridgeSourceKind;
  readonly unavailable: readonly string[];
};

/** Structural view of better-supabase's `apiVersion: 3` `GeneratorConfigView`. */
export type BetterSupabaseGeneratorConfigView = {
  readonly schemas: readonly string[];
  readonly output: string;
  readonly databaseTypesOutput: string;
  readonly casing: BridgeCasing;
  readonly json: Readonly<Record<string, unknown>>;
};

export type BetterSupabaseGeneratorColumn = {
  readonly app: string;
  readonly db: string;
  readonly tsType: string;
  readonly nullable: boolean;
  readonly optional: boolean;
  readonly readonly: boolean;
  readonly values: readonly string[] | undefined;
  readonly json: boolean;
};

export type BetterSupabaseGeneratorTable = {
  readonly key: string;
  readonly schema: string;
  readonly name: string;
  readonly casing: BridgeCasing;
  readonly columns: readonly BetterSupabaseGeneratorColumn[];
};

export type BetterSupabaseGeneratorFunctionArg = {
  readonly name: string;
  readonly tsType: string;
  readonly optional: boolean;
  readonly values: readonly string[] | undefined;
};

export type BetterSupabaseGeneratorFunction = {
  readonly key: string;
  readonly schema: string;
  readonly args: readonly BetterSupabaseGeneratorFunctionArg[];
  readonly returns: string;
  readonly returnsSet: boolean;
  readonly volatility: "immutable" | "stable" | "volatile";
};

export type BetterSupabaseGeneratorModel = {
  readonly tables: readonly BetterSupabaseGeneratorTable[];
  readonly enums: readonly {
    readonly schema: string;
    readonly name: string;
    readonly values: readonly string[];
  }[];
  readonly functions: readonly BetterSupabaseGeneratorFunction[];
  readonly blocks?: readonly unknown[];
};

/** Structural view of `@supabase/postgrest-typegen`'s `GeneratorMetadata`. */
export type PostgrestTable = {
  readonly id?: number;
  readonly schema: string;
  readonly name: string;
  readonly columns?: readonly PostgrestColumn[];
};

export type PostgrestColumn = {
  readonly table_id?: number;
  readonly schema?: string;
  readonly table?: string;
  readonly name: string;
  readonly format: string;
  readonly data_type?: string;
  readonly is_nullable: boolean;
  readonly is_identity?: boolean;
  readonly is_generated?: boolean;
  readonly is_updatable?: boolean;
  readonly default_value?: string | null;
  readonly enums?: readonly string[];
};

export type PostgrestType = {
  readonly id?: number;
  readonly schema: string;
  readonly name: string;
  readonly enums?: readonly string[] | null;
};

export type PostgrestFunctionArg = {
  readonly name: string;
  readonly type?: string;
  readonly format?: string;
  readonly has_default?: boolean;
};

export type PostgrestFunction = {
  readonly schema: string;
  readonly name: string;
  readonly args?: readonly PostgrestFunctionArg[];
  readonly argument_types?: string;
  readonly return_type?: string;
  readonly return_type_relation_id?: number | null;
  readonly is_set_returning_function?: boolean;
  readonly behavior?: string;
};

export type PostgrestGeneratorMetadata = {
  readonly schemas: readonly { readonly name: string }[];
  readonly tables: readonly PostgrestTable[];
  readonly views?: readonly PostgrestTable[];
  readonly columns?: readonly PostgrestColumn[];
  readonly types?: readonly PostgrestType[];
  readonly functions?: readonly PostgrestFunction[];
};

/** Structural view of better-supabase's version 3 `Snapshot`. */
export type BetterSupabaseSnapshot = {
  readonly version: 3;
  readonly schemas: readonly string[];
  readonly generator: PostgrestGeneratorMetadata;
  readonly extras?: Readonly<Record<string, unknown>>;
};

/** Structural view of better-supabase's `apiVersion: 3` `GeneratorInput`. */
export type BetterSupabaseGeneratorInput = {
  readonly introspection: PostgrestGeneratorMetadata;
  readonly extras?: Readonly<Record<string, unknown>>;
  readonly config: BetterSupabaseGeneratorConfigView;
  readonly provenance: BetterSupabaseGeneratorProvenance;
  readonly model: BetterSupabaseGeneratorModel;
};

export type BetterSupabaseGeneratedFile = {
  readonly path: string;
  readonly contents: string;
};

export type BetterSupabaseGeneratorModule = {
  readonly specifier: string;
  readonly export: string;
};

/** Structural view of better-supabase's `apiVersion: 3` `Generator`. */
export type BetterSupabaseGenerator = {
  readonly apiVersion: 3;
  readonly name: string;
  readonly version: string;
  readonly options?: unknown;
  readonly pure?: boolean;
  readonly workerSafe?: boolean;
  readonly module?: BetterSupabaseGeneratorModule;
  readonly generate: (
    input: BetterSupabaseGeneratorInput,
  ) =>
    | readonly BetterSupabaseGeneratedFile[]
    | Promise<readonly BetterSupabaseGeneratedFile[]>;
};

/** Normalized single-mapper schema representation. */
export type BridgeColumn = {
  readonly app: string;
  readonly db: string;
  readonly tsType: string;
  readonly pgType: string;
  readonly nullable: boolean;
  readonly optional: boolean;
  readonly readonly: boolean;
  readonly values: readonly string[] | undefined;
  readonly json: boolean;
};

export type BridgeTable = {
  readonly key: string;
  readonly schema: string;
  readonly name: string;
  readonly qualified: string;
  readonly casing: BridgeCasing;
  readonly columns: readonly BridgeColumn[];
};

export type BridgeEnum = {
  readonly schema: string;
  readonly name: string;
  readonly values: readonly string[];
};

export type BridgeFunctionArg = {
  readonly name: string;
  readonly tsType: string;
  readonly optional: boolean;
  readonly values: readonly string[] | undefined;
};

export type BridgeFunction = {
  readonly key: string;
  readonly schema: string;
  readonly name: string;
  readonly qualified: string;
  readonly signature: string;
  readonly args: readonly BridgeFunctionArg[];
  readonly returns: string;
  readonly returnsSet: boolean;
  readonly volatility: "immutable" | "stable" | "volatile";
};

export type BridgeSchema = {
  readonly source: BridgeSourceKind;
  readonly unavailable: readonly string[];
  readonly casing: BridgeCasing;
  readonly databaseTypesOutput?: string;
  readonly tables: readonly BridgeTable[];
  readonly enums: readonly BridgeEnum[];
  readonly functions: readonly BridgeFunction[];
};

export type PostgrestTypegenLoader = (options: {
  readonly dbUrl: string;
  readonly schemas?: readonly string[];
}) => Promise<PostgrestGeneratorMetadata>;

/** Converts a snake_case database identifier to camelCase. */
export function toCamelCase(value: string): string {
  return value.replaceAll(/_([a-z0-9])/gu, (_, char: string) =>
    char.toUpperCase(),
  );
}

export function columnAppName(dbName: string, casing: BridgeCasing): string {
  return casing === "camel" ? toCamelCase(dbName) : dbName;
}

const PG_NUMBER_TYPES = new Set([
  "int2",
  "int4",
  "int8",
  "float4",
  "float8",
  "numeric",
  "decimal",
  "smallint",
  "integer",
  "bigint",
  "real",
  "double precision",
  "serial",
  "bigserial",
]);

const PG_BOOLEAN_TYPES = new Set(["bool", "boolean"]);

const PG_JSON_TYPES = new Set(["json", "jsonb"]);

const PG_STRING_TYPES = new Set([
  "uuid",
  "text",
  "varchar",
  "bpchar",
  "char",
  "character varying",
  "citext",
  "date",
  "time",
  "timetz",
  "timestamp",
  "timestamptz",
  "interval",
  "bytea",
  "inet",
  "cidr",
  "macaddr",
]);

function enumTsType(values: readonly string[], format: string): string {
  const union = values.map((value) => JSON.stringify(value)).join(" | ");
  return format.startsWith("_") || format.endsWith("[]")
    ? `readonly (${union})[]`
    : union;
}

/** Maps a Postgres format/udt name to its TypeScript type. */
export function pgTypeToTsType(
  format: string,
  enumsByName: ReadonlyMap<string, readonly string[]>,
): {
  readonly tsType: string;
  readonly json: boolean;
  readonly values: readonly string[] | undefined;
} {
  const isArray = format.startsWith("_") || format.endsWith("[]");
  const base = format.startsWith("_")
    ? format.slice(1)
    : format.endsWith("[]")
      ? format.slice(0, -2)
      : format;
  const normalized = base.toLowerCase();

  const enumValues = enumsByName.get(base) ?? enumsByName.get(normalized);
  if (enumValues !== undefined && enumValues.length > 0) {
    return {
      tsType: enumTsType(enumValues, format),
      json: false,
      values: enumValues,
    };
  }
  if (PG_BOOLEAN_TYPES.has(normalized)) {
    return {
      tsType: isArray ? "readonly boolean[]" : "boolean",
      json: false,
      values: undefined,
    };
  }
  if (PG_NUMBER_TYPES.has(normalized)) {
    return {
      tsType: isArray ? "readonly number[]" : "number",
      json: false,
      values: undefined,
    };
  }
  if (PG_JSON_TYPES.has(normalized)) {
    return {
      tsType: isArray ? "readonly unknown[]" : "unknown",
      json: true,
      values: undefined,
    };
  }
  if (PG_STRING_TYPES.has(normalized)) {
    return {
      tsType: isArray ? "readonly string[]" : "string",
      json: false,
      values: undefined,
    };
  }
  if (normalized === "void") {
    return { tsType: "void", json: false, values: undefined };
  }
  return {
    tsType: isArray ? "readonly unknown[]" : "string",
    json: false,
    values: undefined,
  };
}

function isGeneratorInput(
  value: unknown,
): value is BetterSupabaseGeneratorInput {
  return (
    isRecord(value) &&
    isRecord(value["model"]) &&
    isRecord(value["config"]) &&
    isRecord(value["provenance"])
  );
}

function isSnapshot(value: unknown): value is BetterSupabaseSnapshot {
  return (
    isRecord(value) &&
    value["version"] === 3 &&
    isRecord(value["generator"]) &&
    Array.isArray(value["schemas"])
  );
}

function isGeneratorMetadata(
  value: unknown,
): value is PostgrestGeneratorMetadata {
  return (
    isRecord(value) &&
    Array.isArray(value["schemas"]) &&
    Array.isArray(value["tables"])
  );
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function functionSignature(
  name: string,
  args: readonly BridgeFunctionArg[],
): string {
  return `${name}(${args.map((arg) => `${arg.name}: ${arg.tsType}`).join(", ")})`;
}

function normalizeVolatility(
  value: string | undefined,
): "immutable" | "stable" | "volatile" {
  const lower = (value ?? "volatile").toLowerCase();
  if (lower === "immutable" || lower === "stable" || lower === "volatile") {
    return lower;
  }
  return "volatile";
}

function normalizeFromGeneratorInput(
  input: BetterSupabaseGeneratorInput,
): BridgeSchema {
  const casing = input.config.casing;
  const pgTypeByColumn = new Map<string, string>();
  const tablesById = new Map<number, { schema: string; name: string }>();
  for (const table of [
    ...input.introspection.tables,
    ...(input.introspection.views ?? []),
  ]) {
    if (table.id !== undefined) {
      tablesById.set(table.id, { schema: table.schema, name: table.name });
    }
    for (const col of table.columns ?? []) {
      pgTypeByColumn.set(
        `${table.schema}.${table.name}.${col.name}`,
        col.format,
      );
    }
  }
  for (const col of input.introspection.columns ?? []) {
    const owner =
      col.schema !== undefined && col.table !== undefined
        ? { schema: col.schema, name: col.table }
        : col.table_id === undefined
          ? undefined
          : tablesById.get(col.table_id);
    if (owner !== undefined) {
      pgTypeByColumn.set(
        `${owner.schema}.${owner.name}.${col.name}`,
        col.format,
      );
    }
  }

  const tables: BridgeTable[] = input.model.tables
    .map((table) => ({
      key: table.key,
      schema: table.schema,
      name: table.name,
      qualified: `${table.schema}.${table.name}`,
      casing: table.casing,
      columns: [...table.columns]
        .map((col): BridgeColumn => {
          const pgType =
            pgTypeByColumn.get(`${table.schema}.${table.name}.${col.db}`) ??
            col.tsType;
          return {
            app: col.app,
            db: col.db,
            tsType: col.tsType,
            pgType,
            nullable: col.nullable,
            optional: col.optional,
            readonly: col.readonly,
            values: col.values === undefined ? undefined : [...col.values],
            json: col.json,
          };
        })
        .toSorted((a, b) => compareStrings(a.db, b.db)),
    }))
    .toSorted((a, b) => compareStrings(a.qualified, b.qualified));

  const enums: BridgeEnum[] = input.model.enums
    .map((item) => ({
      schema: item.schema,
      name: item.name,
      values: [...item.values],
    }))
    .toSorted((a, b) =>
      compareStrings(`${a.schema}.${a.name}`, `${b.schema}.${b.name}`),
    );

  const functions: BridgeFunction[] = input.model.functions
    .map((fn) => {
      const args: BridgeFunctionArg[] = fn.args.map((arg) => ({
        name: arg.name,
        tsType: arg.tsType,
        optional: arg.optional,
        values: arg.values === undefined ? undefined : [...arg.values],
      }));
      return {
        key: fn.key,
        schema: fn.schema,
        name: fn.key,
        qualified: `${fn.schema}.${fn.key}`,
        signature: functionSignature(`${fn.schema}.${fn.key}`, args),
        args,
        returns: fn.returns,
        returnsSet: fn.returnsSet,
        volatility: fn.volatility,
      };
    })
    .toSorted((a, b) => compareStrings(a.signature, b.signature));

  return {
    source: input.provenance.source,
    unavailable: [...input.provenance.unavailable],
    casing,
    databaseTypesOutput: input.config.databaseTypesOutput,
    tables,
    enums,
    functions,
  };
}

function normalizeFromPostgrestMetadata(
  metadata: PostgrestGeneratorMetadata,
  source: BridgeSourceKind,
  casing: BridgeCasing,
  unavailable: readonly string[],
): BridgeSchema {
  const enums: BridgeEnum[] = (metadata.types ?? [])
    .filter(
      (type): type is PostgrestType & { readonly enums: readonly string[] } =>
        Array.isArray(type.enums) && type.enums.length > 0,
    )
    .map((type) => ({
      schema: type.schema,
      name: type.name,
      values: [...type.enums],
    }))
    .toSorted((a, b) =>
      compareStrings(`${a.schema}.${a.name}`, `${b.schema}.${b.name}`),
    );

  const enumsByName = new Map<string, readonly string[]>();
  for (const item of enums) {
    enumsByName.set(item.name, item.values);
    enumsByName.set(`${item.schema}.${item.name}`, item.values);
  }

  const allRelations = [...metadata.tables, ...(metadata.views ?? [])];
  const byId = new Map<number, string>();
  const columnsByRelation = new Map<string, PostgrestColumn[]>();
  for (const table of allRelations) {
    const qualified = `${table.schema}.${table.name}`;
    if (table.id !== undefined) {
      byId.set(table.id, qualified);
    }
    columnsByRelation.set(qualified, [...(table.columns ?? [])]);
  }
  for (const col of metadata.columns ?? []) {
    const qualified =
      col.schema !== undefined && col.table !== undefined
        ? `${col.schema}.${col.table}`
        : col.table_id === undefined
          ? undefined
          : byId.get(col.table_id);
    if (qualified !== undefined) {
      const list = columnsByRelation.get(qualified) ?? [];
      if (!list.some((existing) => existing.name === col.name)) {
        list.push(col);
      }
      columnsByRelation.set(qualified, list);
    }
  }

  const tables: BridgeTable[] = allRelations
    .map((table) => {
      const qualified = `${table.schema}.${table.name}`;
      const rawColumns = columnsByRelation.get(qualified) ?? [];
      const columns: BridgeColumn[] = rawColumns
        .map((col): BridgeColumn => {
          const mapped = pgTypeToTsType(col.format, enumsByName);
          const colValues =
            Array.isArray(col.enums) && col.enums.length > 0
              ? [...col.enums]
              : mapped.values;
          const tsType =
            colValues !== undefined && mapped.values === undefined
              ? enumTsType(colValues, col.format)
              : mapped.tsType;
          const readonly =
            col.is_generated === true || col.is_updatable === false;
          const optional =
            col.is_nullable ||
            col.is_identity === true ||
            col.is_generated === true ||
            (col.default_value !== undefined && col.default_value !== null);
          return {
            app: columnAppName(col.name, casing),
            db: col.name,
            tsType,
            pgType: col.format,
            nullable: col.is_nullable,
            optional,
            readonly,
            values: colValues,
            json: mapped.json,
          };
        })
        .toSorted((a, b) => compareStrings(a.db, b.db));

      return {
        key: columnAppName(table.name, casing),
        schema: table.schema,
        name: table.name,
        qualified,
        casing,
        columns,
      };
    })
    .toSorted((a, b) => compareStrings(a.qualified, b.qualified));

  const functions: BridgeFunction[] = (metadata.functions ?? [])
    .map((fn) => {
      const args: BridgeFunctionArg[] = (fn.args ?? []).map((arg) => {
        const format = arg.format ?? arg.type ?? "text";
        const mapped = pgTypeToTsType(format, enumsByName);
        return {
          name: arg.name,
          tsType: mapped.tsType,
          optional: arg.has_default === true,
          values: mapped.values,
        };
      });
      const retFormat = fn.return_type ?? "unknown";
      const mappedReturn = pgTypeToTsType(retFormat, enumsByName);
      const qualified = `${fn.schema}.${fn.name}`;
      return {
        key: columnAppName(fn.name, casing),
        schema: fn.schema,
        name: fn.name,
        qualified,
        signature: functionSignature(qualified, args),
        args,
        returns: mappedReturn.tsType,
        returnsSet: fn.is_set_returning_function === true,
        volatility: normalizeVolatility(fn.behavior),
      };
    })
    .toSorted((a, b) => compareStrings(a.signature, b.signature));

  return { source, unavailable, casing, tables, enums, functions };
}

export type NormalizeSchemaOptions = { readonly casing?: BridgeCasing };

/**
 * Single mapper from any supported schema source (BSB `apiVersion: 3`
 * `GeneratorInput`, BSB v3 `Snapshot`, or standalone `GeneratorMetadata`) into
 * PermDock's deterministic `BridgeSchema`.
 */
export function normalizeSchemaInput(
  input:
    | BetterSupabaseGeneratorInput
    | BetterSupabaseSnapshot
    | PostgrestGeneratorMetadata,
  options: NormalizeSchemaOptions = {},
): BridgeSchema {
  if (isGeneratorInput(input)) {
    return normalizeFromGeneratorInput(input);
  }
  const casing = options.casing ?? "snake";
  if (isSnapshot(input)) {
    return normalizeFromPostgrestMetadata(
      input.generator,
      "snapshot",
      casing,
      [],
    );
  }
  if (isGeneratorMetadata(input)) {
    return normalizeFromPostgrestMetadata(input, "metadata", casing, [
      "constraints",
      "policies",
      "triggers",
      "grants",
    ]);
  }
  throw new TypeError(
    "PermDock betterSupabase bridge: expected a better-supabase GeneratorInput (apiVersion: 3), a v3 Snapshot, or PostgREST GeneratorMetadata.",
  );
}

/**
 * Reads a JSON file containing a BSB v3 Snapshot or standalone
 * GeneratorMetadata.
 */
export function readSchemaFile(
  cwd: string,
  filePath: string,
  options: NormalizeSchemaOptions = {},
): BridgeSchema {
  const abs = resolve(cwd, filePath);
  const raw: unknown = JSON.parse(readFileSync(abs, "utf8"));
  if (!isSnapshot(raw) && !isGeneratorMetadata(raw) && !isGeneratorInput(raw)) {
    throw new TypeError(
      `PermDock betterSupabase bridge: '${filePath}' is not a valid better-supabase v3 snapshot or GeneratorMetadata document.`,
    );
  }
  return normalizeSchemaInput(raw, options);
}

/**
 * Loads live Postgres metadata through the optional
 * `@supabase/postgrest-typegen` peer for plain Supabase projects.
 */
export async function loadLivePostgrestMetadata(options: {
  readonly dbUrl: string;
  readonly schemas?: readonly string[];
  readonly loader?: PostgrestTypegenLoader;
}): Promise<BridgeSchema> {
  if (options.loader !== undefined) {
    const metadata = await options.loader({
      dbUrl: options.dbUrl,
      ...(options.schemas === undefined ? {} : { schemas: options.schemas }),
    });
    return normalizeFromPostgrestMetadata(metadata, "live", "snake", []);
  }
  let mod: unknown;
  try {
    // Lazy: @supabase/postgrest-typegen is an optional peer used only for live plain-Supabase introspection.
    const specifier = "@supabase/postgrest-typegen";
    mod = await import(specifier);
  } catch {
    throw new Error(
      "PermDock betterSupabase bridge: live introspection requires the optional peer '@supabase/postgrest-typegen'. Install it or pass a snapshot/metadata file.",
    );
  }
  const fetchMeta = isRecord(mod) ? mod["fetchMetadata"] : undefined;
  if (typeof fetchMeta !== "function") {
    throw new TypeError(
      "PermDock betterSupabase bridge: '@supabase/postgrest-typegen' did not export fetchMetadata.",
    );
  }
  // SAFETY: verified `typeof fetchMeta === "function"` immediately above; matches postgrest-typegen's fetchMetadata signature.
  const invokeFetchMeta = fetchMeta as (args: {
    readonly connectionString: string;
    readonly schemas?: readonly string[];
  }) => Promise<unknown>;
  const metadata: unknown = await invokeFetchMeta({
    connectionString: options.dbUrl,
    ...(options.schemas === undefined ? {} : { schemas: options.schemas }),
  });
  if (!isGeneratorMetadata(metadata)) {
    throw new TypeError(
      "PermDock betterSupabase bridge: '@supabase/postgrest-typegen' returned invalid GeneratorMetadata.",
    );
  }
  return normalizeFromPostgrestMetadata(metadata, "live", "snake", []);
}
