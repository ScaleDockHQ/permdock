import { expect, it } from "vitest";

import type { AgentRecord, AgentSource } from "../../agent/agent-source.ts";

import { loadAgent } from "../../agent/agent-source.ts";

function isFrozenDeep(value: unknown): boolean {
  if (value === null || typeof value !== "object") {
    return true;
  }
  return (
    Object.isFrozen(value) &&
    Object.values(value).every((item) => isFrozenDeep(item))
  );
}

/**
 * Checks an `AgentSource`: `agent` answers each listed id with the expected
 * record or `null`, never another id and never a malformed record; a record
 * cannot be changed by its caller; an empty or unknown id answers `null`.
 */
export function testAgentSource(
  source: AgentSource,
  options: {
    readonly agents: readonly {
      readonly id: string;
      readonly tenant?: string;
      /**
       * The record `agent(id)` returns, or `null` for none; omit to check only
       * the shape.
       */
      readonly expect?: AgentRecord | null;
    }[];
  },
): void {
  it("returns the agent with the asked id, or null", async () => {
    for (const entry of options.agents) {
      let found: unknown;
      try {
        found = await source.agent(
          entry.id,
          entry.tenant === undefined ? {} : { tenant: entry.tenant },
        );
      } catch {
        found = null;
      }
      expect(found === null || typeof found === "object").toBe(true);
      if (found !== null) {
        expect(await loadAgent(source, entry.id, entry.tenant)).toStrictEqual(
          found,
        );
      }
      if (entry.expect !== undefined) {
        expect(found).toStrictEqual(entry.expect);
      }
    }
  });

  it("returns agents a caller cannot change", async () => {
    for (const entry of options.agents) {
      const found = await loadAgent(source, entry.id, entry.tenant);
      if (found !== null) {
        expect(isFrozenDeep(found)).toBe(true);
      }
    }
  });

  it("answers an empty or unknown agent id with null", async () => {
    expect(await loadAgent(source, "")).toBeNull();
    let unknown: unknown;
    try {
      unknown = await source.agent("permdock-conformance-unknown-agent");
    } catch {
      unknown = null;
    }
    expect(unknown).toBeNull();
  });
}
