export { catalogPath } from "./catalog-path.ts";
export { defineConfig } from "./project/config.ts";
export { definePlugin, PLUGIN_API_VERSION } from "./generate/plugin.ts";
export type {
  PermDockPlugin,
  PluginInit,
  PluginInputs,
  PluginTask,
  StagedFiles,
} from "./generate/plugin.ts";
export type {
  OwnedFileEntry,
  OwnershipManifest,
  StaleOutput,
  StaleOutputReason,
  StaleOutputStatus,
} from "./generate/ownership.ts";
export type { PolicyModel } from "./generate/model.ts";
export type {
  ConfigChecks,
  PermDockConfigInput,
} from "./project/config-checks.ts";
export { parseGrantsMarker, parseHookMarker } from "./sql/markers.ts";
export { RUN_TICKET_SCHEMA, SUPPORT_SESSION_SCHEMA } from "./token-schemas.ts";
export type {
  SupabaseGrantsMarker,
  SupabaseHookMarker,
} from "./sql/markers.ts";
export { run } from "./core/run.ts";
export { generateRlsSql } from "./rls-sql.ts";
export type {
  GeneratedGrantKey,
  GeneratedRlsSql,
  GenerateRlsSqlOptions,
} from "./rls-sql.ts";
export {
  PUSHED_POLICY_SCHEMA,
  parsePushedPolicy,
  pushedPolicy,
} from "../catalog/pushed-policy.ts";
export type { PushedGrant, PushedPolicy } from "../catalog/pushed-policy.ts";
export type {
  CatalogActivation,
  CatalogApproval,
  CatalogBreakGlass,
  CatalogConfig,
  CatalogDocument,
  CatalogPermission,
  CatalogResource,
  CatalogRole,
  CatalogScope,
  CatalogSupportAccess,
  CatalogUsage,
  CollectConfig,
  GenConfig,
  GenKind,
  OpenApiAnnotateConfig,
  OpenApiAnnotateExport,
  OpenApiAnnotateOperation,
  OpenApiAnnotateRouteInfo,
  OpenApiConfig,
  PermDockConfig,
  RlsActiveRow,
  RlsApiKeys,
  RlsConfig,
  RlsDialect,
  RlsFunctionMapping,
  RlsManagesEntry,
  RlsMemberships,
  RlsMembershipTable,
  RlsSupportSessions,
  RlsSupportSessionsTable,
  RlsSuspendedMembership,
  RlsSuspendedScope,
  RlsSuspension,
  RlsTarget,
  RunResult,
} from "./types.ts";
