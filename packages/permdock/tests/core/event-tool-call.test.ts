import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

import type { DecisionEvent } from "../../src/index.ts";

import { DECISION_EVENT_SCHEMA, getPermDockSync } from "../../src/index.ts";
import {
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

function decided(toolCall: unknown): DecisionEvent {
  const events: DecisionEvent[] = [];
  const permdock = getPermDockSync(policy, memberUser);
  permdock.on("decision", (event) => {
    // SAFETY: the "decision" channel carries decision events only.
    events.push(event as DecisionEvent);
  });
  // SAFETY: the value tests what a caller without types can pass.
  permdock.decide(permissions.post.update, ownPost, {
    toolCall: toolCall as never,
  });
  const [event] = events;
  if (event === undefined) {
    throw new Error("expected a decision event");
  }
  return event;
}

describe("toolCall on the decision event", () => {
  it("carries the ids DecideOptions.toolCall names", () => {
    const toolCall = {
      operation: "update_post",
      tool: "call_operation",
      toolCallId: "call-1",
      runId: "run-1",
    };
    expect(decided(toolCall).toolCall).toStrictEqual(toolCall);
  });

  it("is absent when the call names none", () => {
    expect(Object.hasOwn(decided(undefined), "toolCall")).toBe(false);
    expect(Object.hasOwn(decided({}), "toolCall")).toBe(false);
  });

  it("drops an id that is not a non-empty string of at most 256 characters, and every other key", () => {
    expect(
      decided({
        operation: "",
        tool: 7,
        toolCallId: "x".repeat(257),
        runId: "run-1",
        approvalId: "apr-1",
      }).toolCall,
    ).toStrictEqual({ runId: "run-1" });
    expect(Object.hasOwn(decided("call-1"), "toolCall")).toBe(false);
  });

  it("fits the decision event schema", () => {
    const ajv = new Ajv2020({
      strict: true,
      allErrors: true,
      allowUnionTypes: true,
    });
    ajv.addFormat("date-time", true);
    const validate = ajv.compile(DECISION_EVENT_SCHEMA);
    const event: unknown = JSON.parse(
      JSON.stringify(
        decided({ operation: "update_post", toolCallId: "call-1" }),
      ),
    );
    expect({ errors: validate(event) ? [] : validate.errors }).toStrictEqual({
      errors: [],
    });
    expect(
      validate({
        // SAFETY: the event passed the schema above, so it is an object.
        ...(event as object),
        toolCall: { operation: "update_post", other: "x" },
      }),
    ).toBe(false);
  });
});
