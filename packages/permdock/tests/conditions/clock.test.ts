import { describe, expect, it } from "vitest";

import {
  canonicalDuration,
  clock,
  clockInstant,
  clockSql,
} from "../../src/conditions/clock.ts";
import { compileWhere } from "../../src/conditions/compile.ts";
import { evaluateCondition } from "../../src/conditions/condition-evaluate.ts";
import { normalizeWhere } from "../../src/conditions/normalize.ts";

const NOW = Date.parse("2026-06-15T12:00:00Z") / 1000;
const HOUR = 3600;
const subject = { principal: null, context: {} };

describe("clock refs", () => {
  it("is plain frozen JSON in canonical form", () => {
    expect(clock.now()).toStrictEqual({ clock: "now" });
    expect(clock.after("P1W")).toStrictEqual({
      clock: "after",
      duration: "P7D",
    });
    expect(clock.before("PT24H")).toStrictEqual({
      clock: "before",
      duration: "PT24H",
    });
    expect(Object.isFrozen(clock.after("P7Y"))).toBe(true);
  });

  it.each([
    "",
    "P",
    "PT",
    "24H",
    "P-1D",
    "P1DT",
    "PT1.5H",
    "P1D2H",
    "tomorrow",
  ])("rejects the duration %j", (duration) => {
    expect(canonicalDuration(duration)).toBeUndefined();
    expect(() => clock.after(duration)).toThrow(/ISO 8601 duration/u);
  });

  it("keeps hours and days distinct so a changed duration is a changed policy", () => {
    expect(canonicalDuration("PT24H")).not.toBe(canonicalDuration("P1D"));
    expect(canonicalDuration("P1Y2M3DT4H5M6.5S")).toBe("P1Y2M3DT4H5M6.5S");
    expect(canonicalDuration("PT0S")).toBe("PT0S");
  });

  it("shifts by calendar units, clamping the day to the month end", () => {
    const jan31 = Date.parse("2026-01-31T10:00:00Z") / 1000;
    expect(
      new Date(clockInstant(clock.after("P1M"), jan31) ?? 0).toISOString(),
    ).toBe("2026-02-28T10:00:00.000Z");
    expect(
      new Date(clockInstant(clock.before("P7Y"), jan31) ?? 0).toISOString(),
    ).toBe("2019-01-31T10:00:00.000Z");
    expect(clockInstant(clock.after("PT24H"), NOW)).toBe(
      (NOW + 24 * HOUR) * 1000,
    );
    expect(clockInstant(clock.now(), NOW)).toBe(NOW * 1000);
  });

  it("compiles to a now() interval", () => {
    expect(clockSql(clock.now())).toBe("now()");
    expect(clockSql(clock.after("PT24H"))).toBe(
      "(now() + interval '24 hours')",
    );
    expect(clockSql(clock.before("P1Y2M3DT4H5M6S"))).toBe(
      "(now() - interval '1 years 2 months 3 days 4 hours 5 minutes 6 seconds')",
    );
  });
});

describe("clock conditions", () => {
  const cancel = normalizeWhere({ startsAt: { gt: clock.after("PT24H") } });
  const startsIn = (hours: number): { startsAt: string } => ({
    startsAt: new Date((NOW + hours * HOUR) * 1000).toISOString(),
  });

  it("reads the wire form back, in any ISO spelling", () => {
    expect(cancel).toStrictEqual({
      op: "gt",
      field: "startsAt",
      value: { clock: "after", duration: "PT24H" },
    });
    expect(
      normalizeWhere({ x: { gt: { clock: "after", duration: "P1W" } } }),
    ).toMatchObject({ value: { duration: "P7D" } });
    expect(() =>
      normalizeWhere({ x: { gt: { clock: "after", duration: "soon" } } }),
    ).toThrow(/clock/u);
    expect(() => normalizeWhere({ x: { in: [clock.now()] } })).toThrow(
      /not in/u,
    );
    expect(() => normalizeWhere({ x: { contains: clock.now() } })).toThrow(
      /not contains/u,
    );
  });

  it("holds at 25 hours and fails at 23 hours", () => {
    expect(evaluateCondition(cancel, startsIn(25), subject, NOW)).toBe(true);
    expect(evaluateCondition(cancel, startsIn(23), subject, NOW)).toBe(false);
  });

  it("compares a Date row value and refuses what is not an instant", () => {
    const row = { startsAt: new Date((NOW + 25 * HOUR) * 1000) };
    expect(evaluateCondition(cancel, row, subject, NOW)).toBe(true);
    expect(evaluateCondition(cancel, { startsAt: "soon" }, subject, NOW)).toBe(
      false,
    );
    expect(evaluateCondition(cancel, { startsAt: null }, subject, NOW)).toBe(
      false,
    );
  });

  it("reads clock.now() with the decision clock", () => {
    const retained = normalizeWhere({ retainUntil: { gt: clock.now() } });
    const row = { retainUntil: "2026-12-31" };
    expect(evaluateCondition(retained, row, subject, NOW)).toBe(true);
    const later = Date.parse("2027-01-01T00:00:00Z") / 1000;
    expect(evaluateCondition(retained, row, subject, later)).toBe(false);
  });

  it("meets a date column on the UTC day", () => {
    const today = normalizeWhere({ day: { gte: clock.now() } });
    expect(evaluateCondition(today, { day: "2026-06-15" }, subject, NOW)).toBe(
      true,
    );
    expect(evaluateCondition(today, { day: "2026-06-14" }, subject, NOW)).toBe(
      false,
    );
  });

  it("binds a computed Date for the ORM compilers", () => {
    const compiled = compileWhere(cancel, {
      now: { epochMilliseconds: NOW * 1000 },
    });
    expect(compiled).toStrictEqual({
      kind: "compare",
      op: "gt",
      field: "startsAt",
      value: new Date((NOW + 24 * HOUR) * 1000),
    });
  });
});
