import type { Delegation } from "../core/subject.ts";

import { isRecord } from "../core/compact.ts";
import { attenuate } from "../core/delegation.ts";
import { freezeCopy } from "../core/freeze.ts";
import { ownRecord } from "../core/paths.ts";

/**
 * What the application knows about one of its agents: who it acts for, whether
 * it may run, and the most it may be delegated.
 */
export type AgentRecord = {
  readonly id: string;
  /** The id of the principal the agent acts for; no other principal may run it. */
  readonly owner: string;
  /** Anything but `'active'` denies every decision of the agent. */
  readonly status: "active" | "suspended";
  /**
   * The delegation template: the most a run of this agent is delegated. A run's
   * own delegation is cut down to it with `attenuate`; a run without one gets
   * the template.
   */
  readonly delegation?: Delegation;
  /** The model ids the agent may call; absent leaves the model gate as it is. */
  readonly models?: readonly string[];
};

/**
 * Live agents by id, read on every instance an agent adapter builds for an
 * `agent` actor. `null`, a throw, a rejection, a record with another id or a
 * malformed record is no agent: every decision of that actor denies.
 */
export type AgentSource = {
  /** Names the implementation in errors and events. */
  readonly name?: string;
  /** The agent as of this request, or `null` for one deleted or unknown. */
  agent: (
    id: string,
    options?: { readonly tenant?: string },
  ) => AgentRecord | null | Promise<AgentRecord | null>;
};

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function stringList(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.every((item: unknown) => typeof item === "string")
  );
}

function delegationShaped(value: unknown): boolean {
  const record = ownRecord(value);
  if (record === undefined) {
    return false;
  }
  const { scopes, authorizationDetails, access } = record;
  return (
    (scopes === undefined || stringList(scopes)) &&
    (authorizationDetails === undefined ||
      (Array.isArray(authorizationDetails) &&
        authorizationDetails.every(
          (detail: unknown) =>
            isRecord(detail) && typeof detail["type"] === "string",
        ))) &&
    (access === undefined || Array.isArray(access))
  );
}

function recordWithId(found: unknown, id: string): AgentRecord | null {
  const record = ownRecord(found);
  if (
    record === undefined ||
    !nonEmpty(id) ||
    record["id"] !== id ||
    !nonEmpty(record["owner"]) ||
    (record["status"] !== "active" && record["status"] !== "suspended") ||
    (record["delegation"] !== undefined &&
      !delegationShaped(record["delegation"])) ||
    (record["models"] !== undefined && !stringList(record["models"]))
  ) {
    return null;
  }
  // SAFETY: an object whose own id, owner, status, delegation and models were each checked above.
  return found as AgentRecord;
}

/**
 * `source.agent(id, { tenant })`, failing closed: an empty id, `null`, a throw,
 * a rejection, a record with another id or a malformed record is `null`. A
 * throw also lands in `errors`.
 */
export async function loadAgent(
  source: AgentSource,
  id: string,
  tenant?: string,
  errors?: unknown[],
): Promise<AgentRecord | null> {
  if (!nonEmpty(id)) {
    return null;
  }
  try {
    const found: unknown = await source.agent(
      id,
      tenant === undefined ? {} : { tenant },
    );
    return recordWithId(found, id);
  } catch (error) {
    errors?.push(error);
    return null;
  }
}

/**
 * The delegation no permission is covered by: an actor that carries it is
 * denied `no-delegation` on every decision.
 */
export const NO_DELEGATION: Delegation = Object.freeze({
  scopes: Object.freeze([]),
});

/**
 * The delegation an `agent` actor runs under: nothing for an agent that is
 * unknown or not active, else the run's delegation cut down to the record's
 * template.
 */
export function agentDelegation(
  record: AgentRecord | null,
  run: Delegation | undefined,
): Delegation | undefined {
  if (record?.status !== "active") {
    return NO_DELEGATION;
  }
  const template = record.delegation;
  if (template === undefined) {
    return run;
  }
  return run === undefined ? template : attenuate(template, run);
}

/**
 * In-process agents for tests and single-replica apps. Each answer is a fresh
 * frozen copy. `tenant` is not a filter, as for a database source.
 */
export function memoryAgentSource(input: {
  readonly agents: readonly AgentRecord[];
}): AgentSource {
  const byId = new Map<string, AgentRecord>();
  for (const agent of input.agents) {
    if (recordWithId(agent, agent.id) === null || byId.has(agent.id)) {
      throw new TypeError(
        "PermDock: memoryAgentSource needs a unique id, an owner and a status of 'active' or 'suspended' per agent",
      );
    }
    byId.set(agent.id, agent);
  }
  return Object.freeze({
    agent(id: string): AgentRecord | null {
      const found = byId.get(id);
      return found === undefined ? null : freezeCopy(structuredClone(found));
    },
  });
}
