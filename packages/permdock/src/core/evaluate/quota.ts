import type { Denial, GrantedDecision } from "../decision.ts";
import type { QuotaVerdict } from "../limits.ts";
import type { Grant } from "../policy-types.ts";
import type { Allow, EvaluationState } from "./state.ts";

import { compact } from "../compact.ts";
import { shouldConsumeQuota } from "../grant-conditions.ts";
import { ownGet } from "../paths.ts";
import { requiresApproval } from "../policy.ts";
import { approvalOf } from "./approval.ts";

export type QuotaState = Pick<GrantedDecision, "quota" | "obligations">;

/** The id of the API key the subject came from, when it came from one. */
function credentialIdOf(state: EvaluationState): string | undefined {
  const credential: unknown = state.subject.principal?.["credential"];
  if (credential === null || typeof credential !== "object") {
    return undefined;
  }
  const id: unknown = Reflect.get(credential, "id");
  return typeof id === "string" ? id : undefined;
}

/** The key id of the verified Web Bot Auth signer, when the actor is one. */
function botIdOf(state: EvaluationState): string | undefined {
  const actor = state.subject.actor;
  return actor?.kind === "web-bot-auth" && actor.id !== ""
    ? actor.id
    : undefined;
}

/**
 * The client key the server adapter set in `context.client`: a non-empty
 * string, `undefined` for anything else.
 */
function clientKeyOf(state: EvaluationState): string | undefined {
  const key: unknown = ownGet(state.subject.context, "client");
  return typeof key === "string" && key !== "" ? key : undefined;
}

/**
 * The quota verdict for one allow: free without a `limit`, unavailable without
 * the `limits()` feature.
 */
function quotaOf(
  state: EvaluationState,
  grant: Grant,
  consume: boolean,
): QuotaVerdict {
  const { env, subject } = state;
  if (grant.limit === undefined) {
    return { ok: true };
  }
  if (env.limits === undefined) {
    return { ok: false, reason: "limit-unavailable" };
  }
  return env.limits.quota({
    cache: env.limitCache,
    limit: grant.limit,
    permissionKey: state.permission.key,
    subjectId: subject.principal?.id ?? "",
    actorId: subject.actor?.id,
    credentialId: credentialIdOf(state),
    botId: botIdOf(state),
    clientKey: clientKeyOf(state),
    tenant: subject.principal?.tenant,
    now: state.now,
    consume,
  });
}

/**
 * The first usable allow whose quota admits the call, or the quota denials.
 * Allows that need no approval come first: allows OR together, so one that
 * grants outright wins over one that asks for approval, whatever their order.
 */
export function quotaAllow(
  state: EvaluationState,
  usable: readonly Allow[],
):
  | {
      readonly allow: Allow;
      readonly approval: Grant["approval"];
      readonly quota: QuotaState;
    }
  | { readonly denials: readonly Denial[] } {
  const denials: Denial[] = [];
  const withApproval = usable.map((candidate) => ({
    candidate,
    approval: approvalOf(state, candidate),
  }));
  const ordered = [
    ...withApproval.filter((item) => !requiresApproval(item.approval)),
    ...withApproval.filter((item) => requiresApproval(item.approval)),
  ];
  for (const { candidate, approval } of ordered) {
    const quota = quotaOf(
      state,
      candidate.grant,
      !requiresApproval(approval) &&
        shouldConsumeQuota(state.options.call, state.env.simulated),
    );
    if (quota.ok) {
      return {
        allow: candidate,
        approval,
        quota: compact({ quota: quota.quota, obligations: quota.obligations }),
      };
    }
    denials.push(
      quota.reason === "limit"
        ? { role: candidate.grant.role, reason: "limit", detail: quota.detail }
        : { role: candidate.grant.role, reason: quota.reason },
    );
  }
  return { denials };
}
