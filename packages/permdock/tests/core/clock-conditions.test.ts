import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { ScanResult } from "../../src/cli/types.ts";
import type { Instant } from "../../src/core/time.ts";

import { buildCatalog } from "../../src/cli/catalog-doc.ts";
import { compileWhere } from "../../src/conditions/compile.ts";
import { expandSnapshot } from "../../src/core/snapshot-compact.ts";
import {
  allow,
  clock,
  definePermissions,
  definePolicy,
  deny,
  fromSnapshot,
  getPermDockSync,
  resource,
  role,
} from "../../src/index.ts";

const NOW = Date.parse("2026-06-15T12:00:00Z") / 1000;
const HOUR = 3600;
const at = (seconds: number): Instant => ({
  epochMilliseconds: seconds * 1000,
});
const iso = (seconds: number): string => new Date(seconds * 1000).toISOString();

const Booking = z.object({
  id: z.string(),
  startsAt: z.iso.datetime(),
  title: z.string(),
});
const Invoice = z.object({
  id: z.string(),
  retainUntil: z.iso.date().nullable(),
});
const permissions = definePermissions({
  booking: resource(Booking, { id: "id", actions: ["read", "cancel"] }),
  invoice: resource(Invoice, { id: "id", actions: ["read", "delete"] }),
});
const subject = (user: { id: string; roles: string[] }) => user;

function build(duration = "PT24H") {
  return definePolicy(permissions, {
    roles: [
      role("customer", [
        allow(permissions.booking.read),
        allow(permissions.booking.cancel, {
          where: { startsAt: { gt: clock.after(duration) } },
        }),
      ]),
      role("clerk", [
        allow(permissions.invoice.delete),
        deny(permissions.invoice.delete, {
          where: { retainUntil: { gt: clock.now() } },
          name: "fiscal-retention",
        }),
      ]),
    ],
    subject,
  });
}

const policy = build();
const booking = (hours: number) => ({
  id: "b1",
  title: "Haircut",
  startsAt: iso(NOW + hours * HOUR),
});

describe("clock conditions in a policy", () => {
  it("cancels at 25 hours before the start and not at 23", () => {
    const permdock = getPermDockSync(policy, { id: "u1", roles: ["customer"] });
    const options = { now: at(NOW) };
    expect(permdock.can(permissions.booking.cancel, booking(25), options)).toBe(
      true,
    );
    expect(permdock.can(permissions.booking.cancel, booking(23), options)).toBe(
      false,
    );
    // As of an instant: the same row, asked a day earlier.
    expect(
      permdock.can(permissions.booking.cancel, booking(23), {
        now: at(NOW - 2 * HOUR),
      }),
    ).toBe(true);
  });

  it("answers from a snapshot with the client's clock", () => {
    const permdock = getPermDockSync(policy, { id: "u1", roles: ["customer"] });
    const snapshot = permdock.snapshot();
    if (snapshot instanceof Promise) {
      throw new TypeError("unsigned snapshot expected");
    }
    const cancel = expandSnapshot(snapshot).grants.find(
      (grant) => grant.permission === "booking.cancel",
    );
    expect(cancel?.clock).toBe(true);
    expect(cancel?.where).toStrictEqual({
      op: "gt",
      field: "startsAt",
      value: { clock: "after", duration: "PT24H" },
    });
    const read = expandSnapshot(snapshot).grants.find(
      (grant) => grant.permission === "booking.read",
    );
    expect(read).not.toHaveProperty("clock");
    const client = fromSnapshot(snapshot);
    const options = { now: at(NOW) };
    expect(client.can(permissions.booking.cancel, booking(25), options)).toBe(
      true,
    );
    expect(client.can(permissions.booking.cancel, booking(23), options)).toBe(
      false,
    );
  });

  it("refuses delete under the retention deny and explains it", () => {
    const permdock = getPermDockSync(policy, { id: "c1", roles: ["clerk"] });
    const options = { now: at(NOW) };
    const held = { id: "i1", retainUntil: "2027-01-01" };
    const free = { id: "i2", retainUntil: "2026-01-01" };
    expect(permdock.can(permissions.invoice.delete, held, options)).toBe(false);
    expect(permdock.can(permissions.invoice.delete, free, options)).toBe(true);
    const explained = permdock.explain(
      permissions.invoice.delete,
      held,
      options,
    );
    expect(explained.outcome).toBe("denied");
    expect(explained.trace.denies.map((grant) => grant.name)).toStrictEqual([
      "fiscal-retention",
    ]);
  });

  it("compiles to a computed Date for where()", () => {
    const permdock = getPermDockSync(policy, { id: "u1", roles: ["customer"] });
    const where = permdock.where(permissions.booking.cancel, {});
    expect(compileWhere(where, { now: at(NOW) })).toMatchObject({
      kind: "compare",
      field: "startsAt",
      value: new Date((NOW + 24 * HOUR) * 1000),
    });
  });

  it("rejects a clock on a column that is not a date-time or date", () => {
    expect(() =>
      definePolicy(permissions, {
        roles: [
          role("r", [
            allow(permissions.booking.cancel, {
              where: { title: { gt: clock.now() } },
            }),
          ]),
        ],
        subject,
      }),
    ).toThrow(/compares 'title' with a clock/u);
    expect(() =>
      definePolicy(permissions, {
        roles: [
          role("r", [
            allow(permissions.booking.cancel, {
              // @ts-expect-error a column the resource does not declare
              where: { missing: { gt: clock.now() } },
            }),
          ]),
        ],
        subject,
      }),
    ).toThrow(/compares 'missing' with a clock/u);
  });

  it("is a type error on a number column", () => {
    const Counter = z.object({ id: z.string(), count: z.number() });
    const counted = definePermissions({
      counter: resource(Counter, { id: "id", actions: ["read"] }),
    });
    allow(counted.counter.read, {
      // @ts-expect-error a clock meets a date-time or date column only
      where: { count: { gt: clock.now() } },
    });
  });

  it("throws in definePolicy for a duration that does not parse", () => {
    expect(() => build("tomorrow")).toThrow(/ISO 8601 duration/u);
  });

  it("changes the policy when the duration changes", () => {
    expect(build("PT12H").fingerprint).not.toBe(build("PT24H").fingerprint);
  });
});

describe("clock conditions in the catalog", () => {
  const scan: ScanResult = {
    roots: [],
    definitionFiles: {},
    usages: {},
    unknown: [],
    dynamic: [],
    roleNames: ["customer", "clerk"],
    planNames: [],
    allowKeys: [],
    snapshots: [],
    unparsed: [],
  };

  it("marks the grant clock: true and carries the duration", () => {
    const catalog = buildCatalog(
      permissions,
      scan,
      "2026-09-29T00:00:00Z",
      policy,
    );
    const cancel = catalog.grants?.find(
      (grant) => grant.permission === "booking.cancel",
    );
    expect(cancel?.clock).toBe(true);
    expect(JSON.stringify(cancel?.where)).toContain("PT24H");
    const read = catalog.grants?.find(
      (grant) => grant.permission === "booking.read",
    );
    expect(read).not.toHaveProperty("clock");
  });
});
