import { describe, expect, it } from "vitest";
import { z } from "zod";

import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  clock,
  definePermissions,
  definePolicy,
  deny,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  booking: resource(
    z.object({ id: z.string(), startsAt: z.iso.datetime(), day: z.iso.date() }),
    { id: "id", actions: ["read", "update", "delete"] },
  ),
});

const policy = definePolicy(permissions, {
  roles: [
    role("customer", [
      allow(permissions.booking.update, {
        where: { startsAt: { gt: clock.after("P1DT2H") } },
      }),
      deny(permissions.booking.delete, {
        where: {
          startsAt: { lt: clock.before("P7Y") },
          day: { gte: clock.now() },
        },
      }),
    ]),
  ],
  subject: (user: { id: string; roles: string[] }) => user,
});

describe("clock conditions in generated SQL", () => {
  const { branches } = compileGrants(
    policy,
    {
      dialect: "supabase",
      tenantClaim: "tenant",
      scopes: scopeList(undefined),
      gucPrefix: "permdock",
      columnTypes: { startsAt: "timestamptz", day: "date" },
    },
    undefined,
    [],
    false,
  );
  const sql = (key: string): string =>
    branches.find((branch) => branch.permissionKey === key)?.using ?? "";

  it("writes the window as a now() interval", () => {
    expect(sql("booking.update")).toContain(
      `"startsAt" > (now() + interval '1 days 2 hours')`,
    );
  });

  it("subtracts for before and cuts a date column to the UTC day", () => {
    const denied = sql("booking.delete");
    expect(denied).toContain(`"startsAt" < (now() - interval '7 years')`);
    expect(denied).toContain(`"day" >= ((now()) at time zone 'UTC')::date`);
  });
});
