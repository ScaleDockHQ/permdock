import type { OperationMeta } from "./operations.ts";
import type { PermDock } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { SnapshotGrant } from "./snapshot-types.ts";

import { tightenApprovalDetailed } from "./approval-policies.ts";
import { decisionTenant } from "./approval-state.ts";
import { decideInternalsOf } from "./internals.ts";
import { reachOf } from "./may-use.ts";
import { scopeList } from "./scopes.ts";

/**
 * What a listing can tell about one permission without a row: usable for some
 * row, usable only with an approval, or never usable. A hint; the call itself
 * is decided in full.
 */
export type ListingVerdict =
  | { readonly outcome: "granted" }
  | { readonly outcome: "approval-required"; readonly reason: "approval" }
  | {
      readonly outcome: "denied";
      readonly reason: "no-grant" | "not-delegated" | "approval";
    };

const ASKS: ListingVerdict = Object.freeze({
  outcome: "approval-required",
  reason: "approval",
});
const GRANTED: ListingVerdict = Object.freeze({ outcome: "granted" });

function denied(
  reason: Extract<ListingVerdict, { outcome: "denied" }>["reason"],
): ListingVerdict {
  return Object.freeze({ outcome: "denied", reason });
}

/**
 * `listingVerdict` for one instance, reading the instance snapshot once. It
 * evaluates nothing: no decision event, no limit and no approval request.
 * `approval-required` means every allow that reaches the permission asks for an
 * approval, by its own `approval` or by an approval policy that matches without
 * a row. A policy with a `where` or `check` is left to the call, and a grant's
 * `exempt` list is not read, so the call can still be granted outright.
 */
export function listingVerdictsOf(
  permdock: PermDock,
): (
  permission: Permission,
  how?: {
    readonly operation?: OperationMeta | undefined;
    readonly untrusted?: boolean | undefined;
  },
) => ListingVerdict {
  const reach = reachOf(permdock);
  const internals = decideInternalsOf(permdock);
  return (permission, how = {}) => {
    const { allows, delegated } = reach(permission);
    if (allows.length === 0) {
      return denied("no-grant");
    }
    if (!delegated) {
      return denied("not-delegated");
    }
    if (internals === undefined) {
      return allows.every((grant) => grant.approval !== undefined)
        ? ASKS
        : GRANTED;
    }
    const { policy, env, subject } = internals;
    const data = env.approvalPolicies;
    if (data === "failed") {
      return denied("approval");
    }
    const code = (policy.approvalPolicies ?? []).filter(
      (entry) => entry.where === undefined && entry.check === undefined,
    );
    const asks = (grant: SnapshotGrant): boolean => {
      const input = {
        permission: permission.key,
        permissionClass: permission.meta.class,
        tenant: decisionTenant(subject, grant.membership),
        subject,
        current: undefined,
        next: undefined,
        now: internals.now(),
        scopes: scopeList(policy.scopes),
        operation: how.operation,
        untrusted: how.untrusted,
      };
      const tightened =
        code.length === 0
          ? grant.approval
          : tightenApprovalDetailed(grant.approval, code, input).approval;
      return (
        (data === undefined ? tightened : data.tighten(tightened, input)) !==
        undefined
      );
    };
    try {
      return allows.every(asks) ? ASKS : GRANTED;
    } catch {
      return ASKS;
    }
  };
}
