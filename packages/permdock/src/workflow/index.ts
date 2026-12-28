export { createPermDock } from "./create.ts";
export {
  HIDDEN_FIELD,
  isHiddenField,
  markHiddenFields,
} from "../agent/hidden-fields.ts";
export type { HiddenField, MarkedRow } from "../agent/hidden-fields.ts";
export type {
  AwaitApprovalOptions,
  AutomationOptions,
  DecideStepOptions,
  RunSource,
  StartAutomationResult,
  StartRunOptions,
  StartRunResult,
  StepVerdict,
  WorkflowPermDock,
  WorkflowPermDockOptions,
} from "./create.ts";
export { pollingApprovalWaiter } from "./waiter.ts";
export type {
  ApprovalWaitOptions,
  ApprovalWaiter,
  PollingApprovalWaiterOptions,
} from "./waiter.ts";
export { memoryAutomationSource, parseAutomation } from "../core/automation.ts";
export type {
  Automation,
  AutomationDecision,
  AutomationMode,
  AutomationRequest,
  AutomationSource,
  MemoryAutomationSource,
} from "../core/automation.ts";
