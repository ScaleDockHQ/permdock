/**
 * The kit every agent adapter (`ai-sdk`, `claude-agent`, `openai`, `eve`)
 * builds on: its runtime imports come from here, never from core or another
 * adapter. The lint rule in `oxlint.config.ts` enforces it.
 */
export { agentRuntime } from "./create.ts";
export {
  HIDDEN_FIELD,
  isHiddenField,
  markHiddenFields,
} from "./hidden-fields.ts";
export type { HiddenField, MarkedFields } from "./hidden-fields.ts";
export { approvalTokenOf } from "./kernel.ts";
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
export { withApp } from "../core/app.ts";
export { compact, isRecord } from "../core/compact.ts";
export {
  PermDockApprovalRequiredError,
  PermDockDeniedError,
} from "../core/errors.ts";
