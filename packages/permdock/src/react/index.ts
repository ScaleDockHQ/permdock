"use client";

export {
  describe,
  requiredPlans,
  approvalHeaders,
  eventSourceRefresh,
  focusRefresh,
  visibilityRefresh,
  broadcastChannelRefresh,
  authzChangeRefresh,
  buildLocalSnapshot,
  localSnapshot,
  parseLocalSnapshotManifest,
} from "../client/kit.ts";

export {
  useApproval,
  useAssignablePermissions,
  useAssignableRoles,
  useDecision,
  useDescribe,
  useFilter,
  useGate,
  useMemberships,
  usePermDock,
  usePermission,
  usePermissions,
  useRedaction,
  useRefreshOn,
  useRoles,
  useSubject,
  useTenant,
} from "./hooks.ts";
export { onlineRefresh } from "./refresh-online.ts";
export { PermDockProvider } from "./provider.tsx";
export { Protected } from "./protected.tsx";
export { useProtectedAction } from "./protected-action.ts";
export type {
  ApprovalHandle,
  ApprovalState,
  ClientPermDock,
  ClientStatus,
  FieldView,
  FilterResult,
  GateMode,
  GateView,
  ProtectedActionHandle,
  ProtectedActionView,
  RolesOptions,
  PermDockDefaults,
  PermDockProviderProps,
  PermissionSet,
  PermissionOutcome,
  PermissionState,
  RedactedRow,
  RedactionView,
  ProtectedProps,
  SubjectView,
  TenantView,
} from "./types.ts";
export type {
  AuthzChangeRefresh,
  EventSourceRefreshOptions,
  RefreshTrigger,
} from "../client/refresh-on.ts";
export type {
  LocalSnapshotData,
  LocalSnapshotOptions,
} from "../client/local.ts";
export type { SnapshotSource } from "../core/interfaces.ts";
export type { LocalSnapshotManifest } from "../core/snapshot-types.ts";
export type { ActionResult, ProtectedAction } from "../core/action-result.ts";
