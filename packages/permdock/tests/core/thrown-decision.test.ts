import { describe, expect, it } from "vitest";

import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { DecideOptions } from "../../src/core/permdock.ts";

import { getPermDockSync } from "../../src/core/permdock.ts";
import { memoryDecisionSink } from "../../src/core/sink.ts";
import { isDecisionEvent } from "../fixtures/decisions.ts";
import { buildPolicy, docPermissions } from "../support/arbitraries.ts";

/** A row that throws on every read, so building the grant's token throws. */
const unreadable = (): unknown =>
  new Proxy(
    {},
    {
      get: () => {
        throw new Error("get throws");
      },
      has: () => {
        throw new Error("has throws");
      },
      ownKeys: () => {
        throw new Error("ownKeys throws");
      },
      getOwnPropertyDescriptor: () => {
        throw new Error("descriptor throws");
      },
      getPrototypeOf: () => {
        throw new Error("prototype throws");
      },
    },
  );

const ROW = { id: "r0", s: null, n: null, b: null, at: null, tags: null };

/** An instance that grants `doc.read` and `doc.update`, with every hook heard. */
function heard() {
  const sink = memoryDecisionSink();
  const permdock = getPermDockSync(
    buildPolicy([
      [
        { effect: "allow", action: "read" },
        {
          effect: "allow",
          action: "update",
          where: { op: "eq", field: "s", value: "x" },
        },
      ],
    ]),
    { id: "u1", roles: ["r0"] },
    { sink },
  );
  const decisions: DecisionEvent[] = [];
  const denied: DecisionEvent[] = [];
  permdock.on("decision", (event) => {
    // SAFETY: the instance emits a DecisionEvent on every 'decision' event.
    decisions.push(event as DecisionEvent);
  });
  permdock.on("denied", (event) => {
    // SAFETY: the instance emits a DecisionEvent on every 'denied' event.
    denied.push(event as DecisionEvent);
  });
  const written = (): DecisionEvent[] => sink.events().filter(isDecisionEvent);
  return { permdock, decisions, denied, written };
}

/** The event without its clock, to compare two events field by field. */
function shape(
  event: DecisionEvent | undefined,
): Omit<DecisionEvent, "at" | "durationMs"> | undefined {
  if (event === undefined) {
    return undefined;
  }
  const { at: _at, durationMs: _durationMs, ...rest } = event;
  return rest;
}

describe("a decision whose evaluation threw", () => {
  const trusted: DecideOptions = { trusted: true };

  it("emits the event a normal deny emits, exactly once, on every hook", () => {
    const { permdock, decisions, denied, written } = heard();
    const decision = permdock.decide(
      docPermissions.doc.read,
      unreadable(),
      trusted,
    );
    expect(decision).toMatchObject({
      outcome: "denied",
      denials: [{ role: null, reason: "validation" }],
    });
    expect(decisions).toHaveLength(1);
    expect(denied).toHaveLength(1);
    expect(written()).toHaveLength(1);
    expect(denied[0]).toBe(decisions[0]);
    expect(shape(written()[0])).toStrictEqual(shape(decisions[0]));

    // A deny that did not throw: the same event but for the reason.
    const normal = heard();
    normal.permdock.decide(docPermissions.doc.update, ROW, trusted);
    expect(shape(decisions[0])).toStrictEqual({
      ...shape(normal.decisions[0]),
      permission: "doc.read",
      scope: "doc:read",
      resource: { type: "doc" },
      denials: [{ role: null, reason: "validation" }],
      alternatives: [],
    });
  });

  it("emits once from can and from explain, with the call that made it", () => {
    const { permdock, decisions } = heard();
    expect(permdock.can(docPermissions.doc.read, unreadable(), trusted)).toBe(
      false,
    );
    permdock.explain(docPermissions.doc.read, unreadable(), trusted);
    expect(decisions.map((event) => [event.outcome, event.call])).toStrictEqual(
      [
        ["denied", "can"],
        ["denied", "explain"],
      ],
    );
  });

  it("emits for a value that is not a permission, with what it can read", () => {
    const { permdock, decisions, written } = heard();
    // SAFETY: not a permission, on purpose.
    const garbage = undefined as unknown as typeof docPermissions.doc.read;
    expect(permdock.decide(garbage, ROW).outcome).toBe("denied");
    expect(decisions).toHaveLength(1);
    expect(written()).toHaveLength(1);
    expect(decisions[0]).toMatchObject({ outcome: "denied", call: "decide" });
  });

  it("emits nothing for a simulated call", () => {
    const { permdock, decisions, written } = heard();
    permdock.decide(docPermissions.doc.read, unreadable(), {
      ...trusted,
      call: "simulate",
    });
    expect([decisions, written()]).toStrictEqual([[], []]);
  });

  it("keeps the denial when a listener throws", () => {
    const { permdock } = heard();
    permdock.on("decision", () => {
      throw new Error("listener throws");
    });
    expect(
      permdock.decide(docPermissions.doc.read, unreadable(), trusted).outcome,
    ).toBe("denied");
  });
});
