/**
 * The kit every UI adapter (`react`, `vue`, `svelte`, `solid`) builds on: its
 * runtime imports come from here, never from core or another adapter. The lint
 * rule in `oxlint.config.ts` enforces it. Client entries stay free of server
 * imports (invariant 8), so nothing here reaches one.
 */
export { boundaryDigest, boundaryFallback } from "./boundary.ts";
export { approvalHeaders } from "./headers.ts";
export { actionApproval, actionRunner } from "./protected-action.ts";
export { providerStore, switchTenant } from "./provider-store.ts";
export {
  authzChangeRefresh,
  broadcastChannelRefresh,
  eventSourceRefresh,
  focusRefresh,
  visibilityRefresh,
} from "./refresh-on.ts";
export { isPromiseLike } from "./source.ts";
export { eagerEvaluator } from "./evaluator-eager.ts";
export { lazyEvaluator } from "./evaluator-lazy.ts";
export { adapterStore } from "./store-options.ts";
export { storeOf } from "./store-core.ts";
export {
  approvalHandle,
  assignablePermissionsView,
  describeWith,
  filterResult,
  gateView,
  livePermDock,
  permissionSet,
  protectedView,
  redactionView,
  rolesView,
  scopedTenant,
  slotContent,
  subjectView,
  tenantView,
} from "./views.ts";
export { compact } from "../core/compact.ts";
export { describe, requiredPlans } from "../core/describe.ts";
export { emptySnapshot } from "../core/snapshot-empty.ts";
export { buildLocalSnapshot, localSnapshot } from "./local.ts";
export { parseLocalSnapshotManifest } from "../core/parse-local-manifest.ts";
