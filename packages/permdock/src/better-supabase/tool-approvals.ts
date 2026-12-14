import type {
  AppToolApproval,
  ToolApprovalCall,
  ToolApprovalResult,
} from "../ai-sdk/create.ts";

import { isRecord } from "../core/compact.ts";

/** better-supabase's `AsyncResult`: awaiting it gives `{ ok, data, error }`. */
type BlockResult<T> = PromiseLike<
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: unknown }
>;

/**
 * The call `blockToolApproval` makes on the ai-chat block's `approvals`:
 * `db.aiChat.approvals` or `createAiChat(...).approvals` from
 * `better-supabase/blocks/ai-chat`. With `approvals: "block"` on the block,
 * `ask` comes from the approvals block's enabled rules for the tool.
 */
export type BlockToolPoliciesClient = {
  readonly policies: (
    organizationId: string,
  ) => BlockResult<Readonly<Record<string, string>>>;
};

export type BlockToolApprovalOptions = {
  /**
   * The tenant whose tool policies decide `call`: an organization id, or a
   * function of the call (read `call.runtimeContext`). `undefined` or a throw
   * denies the call.
   */
  readonly tenant:
    | string
    | ((
        call: ToolApprovalCall,
      ) => string | undefined | Promise<string | undefined>);
};

function denied(reason: string): ToolApprovalResult {
  return { type: "denied", reason };
}

/**
 * An application tool approval for `composeToolApproval` from `permdock/ai-sdk`
 * that reads the tenant's tool policies from better-supabase's ai-chat block:
 * `auto` approves, `ask` asks the user (`user-approval`), `deny` denies, and a
 * tool with no policy is not applicable, so the tool's own `needsApproval`
 * decides. A tenant that cannot be resolved, a failed read, a policy that is
 * not a string and an unknown policy deny. PermDock decides first, so a policy
 * never approves what PermDock denies or sends for approval.
 */
export function blockToolApproval(
  approvals: BlockToolPoliciesClient,
  options: BlockToolApprovalOptions,
): AppToolApproval {
  const { tenant } = options;
  return async (call: ToolApprovalCall): Promise<ToolApprovalResult> => {
    let organizationId: string | undefined;
    try {
      organizationId = typeof tenant === "string" ? tenant : await tenant(call);
    } catch {
      return denied("The tenant of the tool call could not be resolved.");
    }
    if (typeof organizationId !== "string" || organizationId === "") {
      return denied("The tool call has no tenant.");
    }
    let policies: unknown;
    try {
      const read = await approvals.policies(organizationId);
      if (!read.ok) {
        return denied("The tool policies could not be read.");
      }
      policies = read.data;
    } catch {
      return denied("The tool policies could not be read.");
    }
    if (!isRecord(policies)) {
      return denied("The tool policies could not be read.");
    }
    const { toolName } = call.toolCall;
    if (!Object.hasOwn(policies, toolName)) {
      return undefined;
    }
    const policy: unknown = policies[toolName];
    switch (policy) {
      case "auto":
        return "approved";
      case "ask":
        return {
          type: "user-approval",
          reason: `The tenant's policy asks before ${toolName} runs.`,
        };
      case "deny":
        return denied(`The tenant's policy denies ${toolName}.`);
      default:
        return denied(`The tenant's policy for ${toolName} is not known.`);
    }
  };
}
