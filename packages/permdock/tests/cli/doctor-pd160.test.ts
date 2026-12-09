import { afterAll, describe, expect, it } from "vitest";

import { policyRule } from "../../src/cli/doctor/policy-rules.ts";
import { project, removeProjects } from "./doctor-kit.ts";

describe("doctor PD160 clock condition without an index", () => {
  afterAll(removeProjects);

  const MIGRATION = "supabase/migrations/20260101000000_app.sql";
  const TABLE = `create table public.booking (id uuid primary key, org_id uuid, starts_at timestamptz not null);\n`;
  const policy = (using: string): string =>
    `create policy booking_cancel on public.booking for delete to authenticated using (${using});`;

  it("flags a column compared with now() and names the index", async () => {
    const cwd = project({
      [MIGRATION]: `${TABLE}${policy("starts_at > now() + interval '24 hours'")}`,
    });
    const findings = await policyRule("PD160", cwd, {});
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      code: "PD160",
      target: "public.booking.starts_at",
    });
    expect(findings[0]?.message).toContain("compares starts_at with the clock");
    expect(findings[0]?.fix).toContain(
      "create index on public.booking (starts_at)",
    );
  });

  it("reads the clock in either operand order and under a cast", async () => {
    const cwd = project({
      [MIGRATION]: `${TABLE}${policy("(now() - interval '1 day')::timestamptz < starts_at")}`,
    });
    expect(await policyRule("PD160", cwd, {})).toHaveLength(1);
  });

  it("accepts an index that leads with the column", async () => {
    const cwd = project({
      [MIGRATION]: `${TABLE}create index booking_starts_at_idx on public.booking (starts_at);\n${policy("starts_at > now()")}`,
    });
    expect(await policyRule("PD160", cwd, {})).toStrictEqual([]);
  });

  it("leaves a comparison with a constant alone", async () => {
    const cwd = project({
      [MIGRATION]: `${TABLE}${policy("starts_at > '2026-01-01'")}`,
    });
    expect(await policyRule("PD160", cwd, {})).toStrictEqual([]);
  });
});
