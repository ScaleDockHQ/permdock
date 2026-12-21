import type {
  BudgetsConfig,
  CatalogConfig,
  CollectConfig,
  DoctorConfig,
  GenConfig,
  PermDockConfig,
  PowerSyncConfig,
  RlsConfig,
  SupabaseConfig,
} from "../types.ts";

/** The JavaScript kinds a config value may take; `object` excludes arrays. */
export type ValueKind =
  | "string"
  | "boolean"
  | "number"
  | "array"
  | "object"
  | "function";

export type KeyShape = readonly ValueKind[];

const STRING = ["string"] as const satisfies KeyShape;
const BOOLEAN = ["boolean"] as const satisfies KeyShape;
const NUMBER = ["number"] as const satisfies KeyShape;
const ARRAY = ["array"] as const satisfies KeyShape;
const OBJECT = ["object"] as const satisfies KeyShape;
const BOOLEAN_OR_OBJECT = ["boolean", "object"] as const satisfies KeyShape;
const BOOLEAN_OR_ARRAY = ["boolean", "array"] as const satisfies KeyShape;
const BOOLEAN_OR_STRING = ["boolean", "string"] as const satisfies KeyShape;
const STRING_OR_OBJECT = ["string", "object"] as const satisfies KeyShape;

const MODULE = ["string", "object"] as const satisfies KeyShape;

const COLLECT = {
  srcPath: ARRAY,
  out: STRING,
  barrel: BOOLEAN_OR_STRING,
} as const satisfies Record<keyof CollectConfig, KeyShape>;

const CATALOG = { out: STRING } as const satisfies Record<
  keyof CatalogConfig,
  KeyShape
>;

const OPENAPI = {
  doc: ARRAY,
  operations: STRING,
  tenantPaths: ARRAY,
  base: STRING,
  enforcement: STRING,
  annotate: OBJECT,
} as const satisfies Record<
  keyof NonNullable<PermDockConfig["openapi"]>,
  KeyShape
>;

const BETTER_SUPABASE = {
  config: STRING,
  enabled: BOOLEAN,
} as const satisfies Record<
  keyof NonNullable<PermDockConfig["betterSupabase"]>,
  KeyShape
>;

const RLS = {
  tables: OBJECT,
  dialect: STRING,
  memberships: OBJECT,
  membershipSources: ARRAY,
  suspension: OBJECT,
  plans: OBJECT,
  functions: OBJECT,
  inlineFunctions: BOOLEAN,
  force: BOOLEAN,
  fixtures: STRING,
  verify: OBJECT,
  tenantClaim: STRING,
  scopeTypes: OBJECT,
  idTypes: OBJECT,
  roleClaim: STRING,
  roleValues: OBJECT,
  gucPrefix: STRING,
  out: STRING,
  split: ARRAY,
  drizzle: OBJECT,
  prisma: OBJECT,
  schema: STRING,
  authorize: STRING,
  policyPerRole: BOOLEAN,
  customRoles: BOOLEAN_OR_OBJECT,
  qualifiers: OBJECT,
  triggers: OBJECT,
  audit: OBJECT,
  capabilities: BOOLEAN,
  anonymousSignIns: STRING,
  fields: STRING,
  fieldsColumn: BOOLEAN_OR_STRING,
  revokeColumns: BOOLEAN,
  fieldWrites: BOOLEAN,
  policyName: STRING,
  rbac: OBJECT,
  roles: OBJECT,
  actions: OBJECT,
  helpersOnly: BOOLEAN,
  memo: STRING,
  memoLifetime: STRING,
  rowHelpers: BOOLEAN_OR_ARRAY,
  seeds: STRING,
  staticGrants: STRING,
  treeValues: OBJECT,
  trustedReaders: ARRAY,
  contacts: OBJECT,
  migrate: OBJECT,
  shims: BOOLEAN_OR_OBJECT,
  tenants: STRING,
  customRoleWrites: OBJECT,
  anonExecute: BOOLEAN,
  assignments: BOOLEAN_OR_OBJECT,
  approvals: BOOLEAN_OR_OBJECT,
  settings: OBJECT,
  jsonSchema: BOOLEAN_OR_STRING,
  ownershipTriggers: BOOLEAN_OR_OBJECT,
  tenantAuthentication: OBJECT,
  readOnlyActors: BOOLEAN_OR_ARRAY,
  apiKeys: BOOLEAN_OR_OBJECT,
  tokenScopes: BOOLEAN_OR_OBJECT,
  liveSessions: BOOLEAN_OR_STRING,
  realtime: OBJECT,
  storage: OBJECT,
  readAudit: OBJECT,
  manages: OBJECT,
  supportSessions: STRING_OR_OBJECT,
  layout: STRING,
  ownership: STRING,
  services: OBJECT,
  helpersProfile: STRING,
  retainHelpers: ARRAY,
} as const satisfies Record<keyof RlsConfig, KeyShape>;

const SUPABASE = { hook: OBJECT, schemas: STRING } as const satisfies Record<
  keyof SupabaseConfig,
  KeyShape
>;

const POWERSYNC = {
  out: STRING,
  resources: ARRAY,
  action: STRING,
  manifest: STRING,
  tables: OBJECT,
  memberLevel: OBJECT,
} as const satisfies Record<keyof PowerSyncConfig, KeyShape>;

const DOCTOR = {
  sensitiveActions: ARRAY,
  memberships: STRING,
  credentials: STRING,
  clientEntries: ARRAY,
  migrations: ARRAY,
  claims: STRING,
  srcPath: ARRAY,
  cacheHelpers: ARRAY,
  actionGuards: ARRAY,
  aiRecords: BOOLEAN,
  baseline: STRING,
  failOn: STRING,
  severity: OBJECT,
  policies: OBJECT,
} as const satisfies Record<keyof DoctorConfig, KeyShape>;

const BUDGETS = {
  bundle: NUMBER,
  snapshot: OBJECT,
  claims: NUMBER,
} as const satisfies Record<keyof BudgetsConfig, KeyShape>;

const GEN = {
  out: STRING,
  kinds: ARRAY,
  fields: BOOLEAN,
  zod: OBJECT,
} as const satisfies Record<keyof GenConfig, KeyShape>;

export type Section = Exclude<
  keyof PermDockConfig,
  "permissions" | "policy" | "operations" | "plugins" | "seeds"
>;

export type ModuleKey = "permissions" | "policy" | "operations";

/**
 * Every key PermDock reads, per section, with the kinds its value may take.
 * `satisfies` ties each list to `keyof` its section type, so a new option
 * cannot ship without the validator knowing it.
 */
export const CONFIG_SHAPE: Readonly<
  Record<Section, Readonly<Record<string, KeyShape>>>
> = {
  collect: COLLECT,
  catalog: CATALOG,
  openapi: OPENAPI,
  betterSupabase: BETTER_SUPABASE,
  rls: RLS,
  supabase: SUPABASE,
  powersync: POWERSYNC,
  doctor: DOCTOR,
  gen: GEN,
  budgets: BUDGETS,
};

export const MODULE_KEYS: Readonly<Record<ModuleKey, KeyShape>> = {
  permissions: MODULE,
  policy: MODULE,
  operations: MODULE,
};

export function isSection(key: string): key is Section {
  return Object.hasOwn(CONFIG_SHAPE, key);
}

export function isModuleKey(key: string): key is ModuleKey {
  return Object.hasOwn(MODULE_KEYS, key);
}

export function kindOf(value: unknown): ValueKind | undefined {
  if (Array.isArray(value)) {
    return "array";
  }
  const type = typeof value;
  switch (type) {
    case "string":
      return "string";
    case "boolean":
      return "boolean";
    case "number":
      return "number";
    case "function":
      return "function";
    case "object":
      return value === null ? undefined : "object";
    case "bigint":
    case "symbol":
    case "undefined":
      return undefined;
    default: {
      const exhaustive: never = type;
      return exhaustive;
    }
  }
}

export function describeKinds(kinds: KeyShape): string {
  const names = kinds.map((kind) =>
    kind === "array"
      ? "an array"
      : kind === "object"
        ? "an object"
        : `a ${kind}`,
  );
  const last = names.splice(-1, 1).join("");
  return names.length === 0 ? last : `${names.join(", ")} or ${last}`;
}
