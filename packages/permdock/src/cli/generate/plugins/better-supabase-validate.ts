import type { ModelResource, PolicyModel } from "../model.ts";
import type {
  BridgeColumn,
  BridgeFunction,
  BridgeSchema,
  BridgeTable,
} from "./better-supabase-schema.ts";

import { isRecord } from "../../../core/compact.ts";

export type BridgeDiagnosticCode =
  | "BSB_MISSING_TABLE"
  | "BSB_MISSING_COLUMN"
  | "BSB_NULLABILITY_MISMATCH"
  | "BSB_ENUM_MISMATCH"
  | "BSB_ID_TYPE_MISMATCH"
  | "BSB_RPC_OVERLOAD"
  | "BSB_MISSING_RPC";

export type BridgeDiagnostic = {
  readonly code: BridgeDiagnosticCode;
  readonly severity: "error" | "warning";
  readonly resource?: string;
  readonly table?: string;
  readonly column?: string;
  readonly function?: string;
  readonly message: string;
};

export type BridgeResourceMapping = {
  /** Resource name -> `schema.table` (or unqualified table in `public`). */
  readonly tables?: Readonly<Record<string, string>>;
  /** Binding key -> `schema.function` (or unqualified function in `public`). */
  readonly functions?: Readonly<Record<string, string>>;
};

export type ResolvedMappedResource = {
  readonly resource: ModelResource;
  readonly tableName: string;
  readonly table: BridgeTable;
};

export type ResolvedRpcBinding = {
  readonly key: string;
  readonly qualified: string;
  readonly overloads: readonly BridgeFunction[];
};

export type BridgeValidationResult = {
  readonly diagnostics: readonly BridgeDiagnostic[];
  readonly resources: readonly ResolvedMappedResource[];
  readonly rpcs: readonly ResolvedRpcBinding[];
};

function qualifyName(name: string, defaultSchema = "public"): string {
  return name.includes(".") ? name : `${defaultSchema}.${name}`;
}

function findTable(
  schema: BridgeSchema,
  name: string,
): BridgeTable | undefined {
  const qualified = qualifyName(name);
  return schema.tables.find(
    (table) => table.qualified === qualified || table.name === name,
  );
}

function findColumn(
  table: BridgeTable,
  propName: string,
): BridgeColumn | undefined {
  return table.columns.find(
    (col) => col.db === propName || col.app === propName,
  );
}

type SchemaPropertyInfo = {
  readonly allowsNull: boolean;
  readonly types: readonly string[];
  readonly enumValues: readonly string[] | undefined;
  readonly format: string | undefined;
};

function inspectJsonSchemaProperty(raw: unknown): SchemaPropertyInfo {
  if (!isRecord(raw)) {
    return {
      allowsNull: false,
      types: [],
      enumValues: undefined,
      format: undefined,
    };
  }
  const types = new Set<string>();
  let allowsNull = raw["nullable"] === true;
  const typeVal = raw["type"];
  if (typeof typeVal === "string") {
    if (typeVal === "null") {
      allowsNull = true;
    } else {
      types.add(typeVal);
    }
  } else if (Array.isArray(typeVal)) {
    for (const item of typeVal) {
      if (item === "null") {
        allowsNull = true;
      } else if (typeof item === "string") {
        types.add(item);
      }
    }
  }

  let enumValues: string[] | undefined;
  if (Array.isArray(raw["enum"])) {
    const strings: string[] = [];
    for (const item of raw["enum"]) {
      if (item === null) {
        allowsNull = true;
      } else if (typeof item === "string") {
        strings.push(item);
      }
    }
    if (strings.length > 0) {
      enumValues = strings;
    }
  }

  for (const branchKey of ["anyOf", "oneOf"] as const) {
    const branches = raw[branchKey];
    if (!Array.isArray(branches)) {
      continue;
    }
    for (const branch of branches) {
      const info = inspectJsonSchemaProperty(branch);
      if (info.allowsNull) {
        allowsNull = true;
      }
      for (const t of info.types) {
        types.add(t);
      }
      if (info.enumValues !== undefined) {
        enumValues = [...(enumValues ?? []), ...info.enumValues];
      }
    }
  }

  const format = typeof raw["format"] === "string" ? raw["format"] : undefined;

  return {
    allowsNull,
    types: [...types],
    enumValues: enumValues === undefined ? undefined : [...new Set(enumValues)],
    format,
  };
}

function dbIdPrimitiveKind(col: BridgeColumn): "string" | "number" | "unknown" {
  const lower = col.pgType.toLowerCase();
  if (
    lower === "uuid" ||
    lower === "text" ||
    lower === "varchar" ||
    lower === "bpchar" ||
    lower === "citext" ||
    col.tsType === "string"
  ) {
    return "string";
  }
  if (
    lower === "int2" ||
    lower === "int4" ||
    lower === "int8" ||
    lower === "integer" ||
    lower === "bigint" ||
    lower === "smallint" ||
    lower === "serial" ||
    lower === "bigserial" ||
    lower === "numeric" ||
    col.tsType === "number"
  ) {
    return "number";
  }
  return "unknown";
}

function schemaIdPrimitiveKind(
  info: SchemaPropertyInfo,
): "string" | "number" | "unknown" {
  if (
    info.types.includes("string") &&
    !info.types.includes("number") &&
    !info.types.includes("integer")
  ) {
    return "string";
  }
  if (
    (info.types.includes("number") || info.types.includes("integer")) &&
    !info.types.includes("string")
  ) {
    return "number";
  }
  return "unknown";
}

function schemaPropertiesOf(
  resource: ModelResource,
): Readonly<Record<string, unknown>> | undefined {
  if (resource.schema === null) {
    return undefined;
  }
  const properties = resource.schema["properties"];
  return isRecord(properties) ? properties : undefined;
}

/**
 * Validates mapped PermDock policy resources and RPCs against a normalized
 * `BridgeSchema`. Preserves narrower domain validators (such as string formats,
 * bounds, or enum subsets on text columns) without false positives.
 */
export function validateBetterSupabaseSchema(
  model: PolicyModel,
  schema: BridgeSchema,
  mapping: BridgeResourceMapping = {},
): BridgeValidationResult {
  const diagnostics: BridgeDiagnostic[] = [];
  const resolvedResources: ResolvedMappedResource[] = [];

  const sortedResources = [...model.resources].toSorted((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );

  for (const resource of sortedResources) {
    const configuredTable = mapping.tables?.[resource.name];
    const hasSchema = resource.schema !== null;
    if (configuredTable === undefined && !hasSchema) {
      continue;
    }
    const tableName = qualifyName(configuredTable ?? resource.name);
    const table = findTable(schema, tableName);
    if (table === undefined) {
      diagnostics.push({
        code: "BSB_MISSING_TABLE",
        severity: "error",
        resource: resource.name,
        table: tableName,
        message: `Resource '${resource.name}' maps to table '${tableName}', which does not exist in the schema.`,
      });
      continue;
    }

    resolvedResources.push({ resource, tableName: table.qualified, table });

    const properties = schemaPropertiesOf(resource);
    if (properties === undefined) {
      continue;
    }

    const idPropName = resource.id;
    const idColumn = findColumn(table, idPropName);
    if (idColumn === undefined) {
      diagnostics.push({
        code: "BSB_MISSING_COLUMN",
        severity: "error",
        resource: resource.name,
        table: table.qualified,
        column: idPropName,
        message: `Resource '${resource.name}' declares id column '${idPropName}', which does not exist on '${table.qualified}'.`,
      });
    } else if (Object.hasOwn(properties, idPropName)) {
      const idInfo = inspectJsonSchemaProperty(properties[idPropName]);
      const dbKind = dbIdPrimitiveKind(idColumn);
      const schemaKind = schemaIdPrimitiveKind(idInfo);
      if (
        dbKind !== "unknown" &&
        schemaKind !== "unknown" &&
        dbKind !== schemaKind
      ) {
        diagnostics.push({
          code: "BSB_ID_TYPE_MISMATCH",
          severity: "error",
          resource: resource.name,
          table: table.qualified,
          column: idColumn.db,
          message: `Resource '${resource.name}' declares id '${idPropName}' as ${schemaKind}, but '${table.qualified}.${idColumn.db}' is ${idColumn.pgType} (${dbKind}).`,
        });
      }
    }

    const propNames = Object.keys(properties).toSorted();
    for (const propName of propNames) {
      const col = findColumn(table, propName);
      if (col === undefined) {
        if (propName !== idPropName) {
          diagnostics.push({
            code: "BSB_MISSING_COLUMN",
            severity: "error",
            resource: resource.name,
            table: table.qualified,
            column: propName,
            message: `Resource '${resource.name}' declares field '${propName}', which does not exist on '${table.qualified}'.`,
          });
        }
        continue;
      }

      const info = inspectJsonSchemaProperty(properties[propName]);

      if (col.nullable && !info.allowsNull) {
        diagnostics.push({
          code: "BSB_NULLABILITY_MISMATCH",
          severity: "error",
          resource: resource.name,
          table: table.qualified,
          column: col.db,
          message: `Column '${table.qualified}.${col.db}' is nullable in Postgres, but resource '${resource.name}' schema '${propName}' does not allow null.`,
        });
      } else if (!col.nullable && info.allowsNull) {
        diagnostics.push({
          code: "BSB_NULLABILITY_MISMATCH",
          severity: "warning",
          resource: resource.name,
          table: table.qualified,
          column: col.db,
          message: `Column '${table.qualified}.${col.db}' is NOT NULL in Postgres, but resource '${resource.name}' schema '${propName}' allows null.`,
        });
      }

      // Check enum values when Postgres defines a closed enum/check set.
      // Narrower domain validators on plain text/numeric columns are preserved.
      if (col.values !== undefined && info.enumValues !== undefined) {
        const dbSet = new Set(col.values);
        const schemaSet = new Set(info.enumValues);
        const extraInPolicy = info.enumValues.filter((v) => !dbSet.has(v));
        if (extraInPolicy.length > 0) {
          diagnostics.push({
            code: "BSB_ENUM_MISMATCH",
            severity: "error",
            resource: resource.name,
            table: table.qualified,
            column: col.db,
            message: `Resource '${resource.name}' schema '${propName}' allows enum value(s) ${extraInPolicy.map((v) => `'${v}'`).join(", ")} not present in '${table.qualified}.${col.db}' (${col.values.join(", ")}).`,
          });
        }
        const missingInPolicy = col.values.filter((v) => !schemaSet.has(v));
        if (missingInPolicy.length > 0) {
          diagnostics.push({
            code: "BSB_ENUM_MISMATCH",
            severity: "warning",
            resource: resource.name,
            table: table.qualified,
            column: col.db,
            message: `Column '${table.qualified}.${col.db}' defines enum value(s) ${missingInPolicy.map((v) => `'${v}'`).join(", ")} omitted from resource '${resource.name}' schema '${propName}'.`,
          });
        }
      }
    }
  }

  // Group schema functions by qualified name to detect RPC overloads.
  const functionsByQualified = new Map<string, BridgeFunction[]>();
  for (const fn of schema.functions) {
    const list = functionsByQualified.get(fn.qualified) ?? [];
    list.push(fn);
    functionsByQualified.set(fn.qualified, list);
  }

  const rpcs: ResolvedRpcBinding[] = [];
  if (
    mapping.functions !== undefined &&
    Object.keys(mapping.functions).length > 0
  ) {
    for (const key of Object.keys(mapping.functions).toSorted()) {
      const target = mapping.functions[key];
      if (target === undefined) {
        continue;
      }
      const qualified = qualifyName(target);
      const overloads = functionsByQualified.get(qualified) ?? [];
      if (overloads.length === 0) {
        diagnostics.push({
          code: "BSB_MISSING_RPC",
          severity: "error",
          function: qualified,
          message: `Mapped RPC '${key}' targets '${qualified}', which does not exist in the schema.`,
        });
        continue;
      }
      if (overloads.length > 1) {
        diagnostics.push({
          code: "BSB_RPC_OVERLOAD",
          severity: "warning",
          function: qualified,
          message: `RPC '${qualified}' has ${String(overloads.length)} overloads (${overloads.map((o) => o.signature).join("; ")}); disambiguate or select one signature.`,
        });
      }
      rpcs.push({ key, qualified, overloads });
    }
  } else {
    for (const qualified of [...functionsByQualified.keys()].toSorted()) {
      const overloads = functionsByQualified.get(qualified) ?? [];
      const [first] = overloads;
      if (first === undefined) {
        continue;
      }
      if (overloads.length > 1) {
        diagnostics.push({
          code: "BSB_RPC_OVERLOAD",
          severity: "warning",
          function: qualified,
          message: `RPC '${qualified}' has ${String(overloads.length)} overloads (${overloads.map((o) => o.signature).join("; ")}); disambiguate or select one signature.`,
        });
      }
      rpcs.push({ key: first.key, qualified, overloads });
    }
  }

  return { diagnostics, resources: resolvedResources, rpcs };
}
