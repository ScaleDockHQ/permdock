import type { ApprovalErrorCode } from "./errors.ts";
import type {
  ApprovalRequest,
  ApprovalStore,
  ApprovalVerdict,
} from "./types.ts";

import { isApprovalError } from "./errors.ts";
import { resolveApproval } from "./helpers.ts";

/**
 * Why one token of `resolveApprovals` was not resolved: a cause
 * `resolveApproval` throws, or `approval-unavailable` when the store or a
 * lookup failed.
 */
export type ApprovalResolveFailureCause =
  | ApprovalErrorCode
  | "approval-unavailable";

/** What `resolveApprovals` answers for one token. */
export type ApprovalResolution =
  | {
      readonly token: string;
      readonly ok: true;
      readonly request: ApprovalRequest;
    }
  | {
      readonly token: string;
      readonly ok: false;
      readonly cause: ApprovalResolveFailureCause;
    };

/**
 * Resolves several pending requests with one verdict, for an approver who
 * answers a list in one action. Each token goes through `resolveApproval` on
 * its own, in input order: every request stays its own record with its own
 * approver checks, is consumed once by its own call, and a token that fails
 * leaves the others untouched. Answers one result per distinct token and never
 * throws; a value that is not a non-empty string is skipped.
 */
export async function resolveApprovals(
  store: ApprovalStore,
  tokens: readonly string[],
  verdict: ApprovalVerdict,
  options: Parameters<typeof resolveApproval>[3] = {},
): Promise<readonly ApprovalResolution[]> {
  const distinct = new Set<string>();
  for (const token of Array.isArray(tokens) ? tokens : []) {
    if (typeof token === "string" && token !== "") {
      distinct.add(token);
    }
  }
  const results: ApprovalResolution[] = [];
  // One token at a time, in input order: the next starts when this one ended.
  const from = async (
    index: number,
    list: readonly string[],
  ): Promise<void> => {
    const token = list[index];
    if (token === undefined) {
      return;
    }
    try {
      const request = await resolveApproval(store, token, verdict, options);
      results.push({ token, ok: true, request });
    } catch (error) {
      results.push({
        token,
        ok: false,
        cause: isApprovalError(error) ? error.code : "approval-unavailable",
      });
    }
    await from(index + 1, list);
  };
  await from(0, [...distinct]);
  return results;
}
