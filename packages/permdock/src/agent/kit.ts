/**
 * The kit every agent adapter (`ai-sdk`, `claude-agent`, `openai`, `eve`,
 * `mcp`, `a2a`) builds on: its runtime imports come from here, never from core
 * or another adapter. The lint rule in `oxlint.config.ts` enforces it.
 */
export { agentRuntime } from "./create.ts";
export { refusalText } from "./denied-text.ts";
export {
  HIDDEN_FIELD,
  isHiddenField,
  markHiddenFields,
} from "./hidden-fields.ts";
export type { HiddenField, MarkedRow } from "./hidden-fields.ts";
export { approvalTokenOf, createAgentKernel } from "./kernel.ts";
export { boundedMap } from "./lru.ts";
export {
  CALL_OPERATION,
  callOperationInput,
  DESCRIBE_OPERATION,
  describeOperation,
  describeOperationInput,
  parseOperationInput,
  SEARCH_OPERATIONS,
  searchOperations,
  searchOperationsInput,
  unknownOperation,
} from "./operation-tools.ts";
export { stepUpText } from "./step-up.ts";
export { isApprovalError } from "../approvals/errors.ts";
export { resolveApproval } from "../approvals/helpers.ts";
export { memoryStepStore } from "../approvals/step-store.ts";
export { withApp } from "../core/app.ts";
export { approverLeaves } from "../core/approvers.ts";
export { canonicalJson } from "../core/canonical-json.ts";
export { clientNameOf } from "../core/clients.ts";
export { compact, isRecord } from "../core/compact.ts";
export {
  authorizationDetailsOf,
  delegationFrom,
} from "../core/delegation-input.ts";
export { actorMayCallTool } from "../core/delegation.ts";
export { describe } from "../core/describe.ts";
export {
  PermDockApprovalRequiredError,
  PermDockDeniedError,
} from "../core/errors.ts";
export { freezeDeep } from "../core/freeze.ts";
export { instanceOptions } from "../core/instance-options.ts";
export {
  challengeScope,
  hasScope,
  scopesReaching,
} from "../core/oauth-scopes.ts";
export { annotationsFor } from "../core/permission-leaf.ts";
export { listPermissions } from "../core/permission-registry.ts";
export { principalDisplay } from "../core/principal-display.ts";
export { problemType, statusProblem } from "../core/problem-types.ts";
export { resourceRef } from "../core/resource-ref.ts";
export { bytesToBase64Url } from "../core/sha256.ts";
export { anonymousSubject } from "../core/subject.ts";
export {
  approvalToolRefusal,
  deniedToolRefusal,
  toolErrorResult,
} from "../core/tool-refusal.ts";
export { composeWraps } from "../core/wrap.ts";
export { mapClaimsToSubject } from "../jwt/map-claims.ts";
export { decideAll } from "../server/decide-set.ts";
export {
  bearerChallenge,
  methodNotAllowed,
  problemResponse,
  protectedResourceMetadataUrl,
  stepUpOf,
  wwwAuthenticate,
} from "../server/problem.ts";
