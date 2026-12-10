import type { AgentRun } from "./subject.ts";

import { compact } from "./compact.ts";
import { ownRecord } from "./paths.ts";

function principalId(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

/**
 * `value` as an `AgentRun` read from its own properties, or `undefined` when
 * `requestedBy` is not a non-empty string or `continuedBy` is set to anything
 * else.
 */
export function agentRunOf(value: unknown): AgentRun | undefined {
  const record = ownRecord(value);
  if (record === undefined) {
    return undefined;
  }
  const { requestedBy, continuedBy } = record;
  if (
    !principalId(requestedBy) ||
    (continuedBy !== undefined && !principalId(continuedBy))
  ) {
    return undefined;
  }
  return Object.freeze(compact<AgentRun>({ requestedBy, continuedBy }));
}

/** The principal whose grants decide the run: the responder, else the requester. */
export function runPrincipal(run: AgentRun): string {
  return run.continuedBy ?? run.requestedBy;
}
