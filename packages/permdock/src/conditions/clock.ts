import type { ConditionClock } from "./ast.ts";

import { freezeDeep } from "../core/freeze.ts";

type Parts = {
  readonly months: number;
  readonly days: number;
  readonly seconds: number;
};

const DURATION =
  /^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d{1,3})?)S)?)?$/u;

type Components = {
  readonly years: number;
  readonly months: number;
  readonly days: number;
  readonly hours: number;
  readonly minutes: number;
  readonly seconds: number;
};

function componentsOf(duration: string): Components | undefined {
  const match = DURATION.exec(duration);
  if (match === null || duration.endsWith("T") || duration === "P") {
    return undefined;
  }
  const [, years, months, weeks, days, hours, minutes, seconds] = match;
  const parsed = {
    years: Number(years ?? 0),
    months: Number(months ?? 0),
    days: Number(days ?? 0) + Number(weeks ?? 0) * 7,
    hours: Number(hours ?? 0),
    minutes: Number(minutes ?? 0),
    seconds: Number(seconds ?? 0),
  };
  return Object.values(parsed).every((part) =>
    Number.isSafeInteger(part * 1000),
  )
    ? parsed
    : undefined;
}

/**
 * `duration` in canonical form, or `undefined` when it is not an ISO 8601
 * duration of years, months, weeks, days, hours, minutes and seconds with
 * unsigned whole numbers (seconds may carry milliseconds). Weeks fold into
 * days; units never fold into each other, so `PT24H` and `P1D` stay distinct
 * policies.
 */
export function canonicalDuration(duration: string): string | undefined {
  const parts = componentsOf(duration);
  if (parts === undefined) {
    return undefined;
  }
  const date =
    (parts.years > 0 ? `${parts.years}Y` : "") +
    (parts.months > 0 ? `${parts.months}M` : "") +
    (parts.days > 0 ? `${parts.days}D` : "");
  const time =
    (parts.hours > 0 ? `${parts.hours}H` : "") +
    (parts.minutes > 0 ? `${parts.minutes}M` : "") +
    (parts.seconds > 0 ? `${parts.seconds}S` : "");
  return date === "" && time === ""
    ? "PT0S"
    : `P${date}${time === "" ? "" : `T${time}`}`;
}

function partsOf(duration: string): Parts | undefined {
  const parts = componentsOf(duration);
  if (parts === undefined) {
    return undefined;
  }
  return {
    months: parts.years * 12 + parts.months,
    days: parts.days,
    seconds: parts.hours * 3600 + parts.minutes * 60 + parts.seconds,
  };
}

function daysIn(year: number, month: number): number {
  return new Date(Date.UTC(year, month + 1, 0)).getUTCDate();
}

/**
 * `millis` shifted by `sign` times `parts`: whole months first with the day
 * clamped to the month's end, then days, then seconds, all in UTC, as Postgres
 * adds an `interval` to a `timestamptz` under a UTC session.
 */
function shift(millis: number, parts: Parts, sign: 1 | -1): number {
  const at = new Date(millis);
  const total =
    at.getUTCFullYear() * 12 + at.getUTCMonth() + sign * parts.months;
  const year = Math.floor(total / 12);
  const month = total - year * 12;
  const day = Math.min(at.getUTCDate(), daysIn(year, month));
  const moved = new Date(millis);
  moved.setUTCFullYear(year, month, day);
  return (
    moved.getTime() +
    sign * (parts.days * 86_400_000 + Math.round(parts.seconds * 1000))
  );
}

/**
 * The instant a clock reference names when the decision clock reads `now` (Unix
 * seconds); `undefined` for a duration that does not parse or a result outside
 * the `Date` range, which a caller treats as no match.
 */
export function clockInstant(
  value: ConditionClock,
  now: number,
): number | undefined {
  const base = now * 1000;
  if (value.clock === "now") {
    return Number.isFinite(base) ? base : undefined;
  }
  const parts = partsOf(value.duration ?? "");
  if (parts === undefined || !Number.isFinite(base)) {
    return undefined;
  }
  const moved = shift(base, parts, value.clock === "after" ? 1 : -1);
  return Number.isFinite(new Date(moved).getTime()) ? moved : undefined;
}

/**
 * `now()` plus or minus an `interval` literal for the reference, or `now()`
 * itself; `undefined` for a duration that does not parse.
 */
export function clockSql(value: ConditionClock): string | undefined {
  if (value.clock === "now") {
    return "now()";
  }
  const canonical = canonicalDuration(value.duration ?? "");
  const parts = componentsOf(canonical ?? "");
  if (canonical === undefined || parts === undefined) {
    return undefined;
  }
  const units: string[] = [];
  const add = (amount: number, unit: string): void => {
    if (amount > 0) {
      units.push(`${amount} ${unit}`);
    }
  };
  add(parts.years, "years");
  add(parts.months, "months");
  add(parts.days, "days");
  add(parts.hours, "hours");
  add(parts.minutes, "minutes");
  add(parts.seconds, "seconds");
  if (units.length === 0) {
    return "now()";
  }
  return `(now() ${value.clock === "after" ? "+" : "-"} interval '${units.join(" ")}')`;
}

function offset(clock: "after" | "before", duration: string): ConditionClock {
  const canonical = canonicalDuration(duration);
  if (canonical === undefined) {
    throw new TypeError(
      `PermDock: clock.${clock}() needs an ISO 8601 duration such as 'PT24H' or 'P7D', got '${duration}'`,
    );
  }
  return freezeDeep({ clock, duration: canonical });
}

/**
 * The clock as a condition operand. `clock.now()` is the decision instant;
 * `clock.after('PT24H')` is that instant plus 24 hours, `clock.before('P7D')`
 * minus 7 days. A duration that does not parse throws, so `definePolicy` fails
 * as a bad `validUntil` does.
 */
export const clock: {
  readonly now: () => ConditionClock;
  readonly after: (duration: string) => ConditionClock;
  readonly before: (duration: string) => ConditionClock;
} = Object.freeze({
  now: (): ConditionClock => freezeDeep({ clock: "now" as const }),
  after: (duration: string): ConditionClock => offset("after", duration),
  before: (duration: string): ConditionClock => offset("before", duration),
});
