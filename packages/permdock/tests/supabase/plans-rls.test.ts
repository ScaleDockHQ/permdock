import Ajv2020 from "ajv/dist/2020.js";
import { readFileSync } from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";

import { PERMDOCK_CLAIMS_SCHEMA } from "../../src/cli/claims-schema.ts";
import { pd164 } from "../../src/cli/doctor/plans.ts";
import {
  supabaseHookManifest,
  supabaseHookSql,
} from "../../src/cli/supabase-hook/supabase-hook.ts";
import { readMemberships } from "../../src/core/read-memberships.ts";
import { scopeList } from "../../src/core/scopes.ts";
import { allow, definePolicy, getPermDockSync, plan } from "../../src/index.ts";
import {
  parseSupabaseManifest,
  subjectFromSupabase,
  tableMembershipSource,
} from "../../src/supabase/index.ts";
import { project, removeProjects } from "../cli/doctor-kit.ts";
import { rlsGenerate } from "../cli/rls-call.ts";
import { reasonOf } from "../fixtures/decisions.ts";
import { permissions, policy } from "../fixtures/supabase-plans.ts";

const PLANS = {
  table: "public.organization_plans",
  tenant: "organization_id",
  plan: "plan",
  expiresAt: "expires_at",
};

describe("rls generate with plan grantees", () => {
  afterAll(removeProjects);

  const fixture = path.join(
    import.meta.dirname,
    "../fixtures/supabase-plans.ts",
  );

  async function generate(
    rls: Record<string, unknown>,
  ): Promise<{ code: number; sql: string; output: string }> {
    const cwd = project({
      "permdock.config.ts": `export default ${JSON.stringify({
        permissions: fixture,
        policy: fixture,
        rls: { dialect: "supabase", ...rls },
      })};\n`,
    });
    const result = await rlsGenerate(["--out", "rls.sql"], { cwd });
    let sql = "";
    try {
      sql = readFileSync(path.join(cwd, "rls.sql"), "utf8");
    } catch {
      sql = "";
    }
    return { code: result.code, sql, output: result.stdout + result.stderr };
  }

  it("refuses a plan grantee without rls.plans and names the option", async () => {
    const { code, output } = await generate({});
    expect(code).not.toBe(0);
    expect(output).toContain("rls.plans");
  });

  it("ANDs one uncorrelated tenants_with_plan call into each gated grant", async () => {
    const { code, sql, output } = await generate({ plans: PLANS });
    expect({ code, output }).toMatchObject({ code: 0 });
    expect(sql).toContain(
      `"organization_id" = any(array(select "permdock".tenants_with_plan('stable')))`,
    );
    expect(sql).not.toContain("tenants_with_plan('retail')");
    expect(
      sql.match(/create or replace function \S*tenants_with_plan\(/gu),
    ).toHaveLength(1);
  });

  it("reads the plans claim in jwt mode and the table in database mode", async () => {
    const jwt = await generate({ plans: PLANS, authorize: "jwt" });
    expect(jwt.sql).toContain("(m -> 'plans') ? p_plan");
    expect(jwt.sql).not.toContain('"organization_plans"');
    expect(jwt.sql).toContain(
      "p_plan = any(array['retail', 'stable']::text[])",
    );
    const database = await generate({ plans: PLANS, authorize: "database" });
    expect(database.sql).toContain('"public"."organization_plans"');
    expect(database.sql).toContain('p."expires_at" > now()');
    // Compares the indexed tenant column without casting it to text.
    expect(database.sql).toContain('where p."organization_id" = t.id');
    expect(database.sql).not.toContain('p."organization_id"::text');

    const memoized = await generate({
      plans: PLANS,
      authorize: "database",
      memo: "permdock",
    });
    expect(memoized.sql).toContain("'permdock.m.' || 'plan_organization'");
    expect(memoized.sql).toContain("coalesce(p_plan, '')");
    expect(memoized.sql).toContain(
      'create trigger "permdock_memo_generation"\n  after insert or update or delete on "public"."organization_plans"',
    );
  });

  it("refuses rls.plans without a declared plan or a column", async () => {
    const { code, output } = await generate({
      plans: { table: "organization_plans", tenant: "organization_id" },
    });
    expect(code).not.toBe(0);
    expect(output).toContain("rls.plans.plan");
  });
});

describe("the hook with rls.plans", () => {
  const config = (rls: Record<string, unknown>): PermDockConfig => ({
    rls: { dialect: "supabase", ...rls },
    supabase: {
      hook: {
        roles: false,
        memberships: [tableMembershipSource({ table: "memberships" })],
      },
    },
  });
  const scopes = scopeList(policy.scopes);

  it("writes the plans entry on root-scope memberships in jwt mode", () => {
    const { sql } = supabaseHookSql(scopes, config({ plans: PLANS }));
    expect(sql).toContain(
      "jsonb_build_object('plans', jsonb_agg(p.\"plan\"::text",
    );
    expect(sql).toContain('from "public"."organization_plans" p');
    expect(sql).toContain("x.entry ->> 'scope' = 'organization'");
    expect(sql).toContain('p."expires_at" > now()');
    // The invoker hook reads through the definer memberships_for: no grant on the plans table.
    expect(sql).not.toMatch(/grant select on[^\n]*organization_plans/u);
  });

  it("bumps authz_ver for the members of the tenants whose plan rows change", () => {
    const { sql } = supabaseHookSql(scopes, config({ plans: PLANS }));
    expect(sql).toContain("permdock_bump_authz_version_plans");
    for (const event of ["insert", "update", "delete"]) {
      expect(sql).toContain(`permdock_authz_version_plans_${event}`);
    }
    expect(sql).toContain("m.\"scope\" = 'organization'");
  });

  it("writes nothing without rls.plans or in database mode", () => {
    for (const rls of [{}, { plans: PLANS, authorize: "database" }]) {
      const { sql } = supabaseHookSql(scopes, config(rls));
      expect(sql).not.toContain("'plans'");
      expect(sql).not.toContain("permdock_bump_authz_version_plans");
    }
  });

  it("lists the helper and the table in the manifest", () => {
    const manifest = supabaseHookManifest(
      scopes,
      config({ plans: PLANS }),
      {},
      policy,
    );
    expect(manifest.rls.plans).toStrictEqual({
      table: "public.organization_plans",
      tenant: "organization_id",
      plan: "plan",
      expiresAt: "expires_at",
      function: "tenants_with_plan",
    });
    expect(
      manifest.rls.helpers.find((item) => item.name === "tenants_with_plan"),
    ).toStrictEqual({
      name: "tenants_with_plan",
      args: "p_plan text",
      returns: "setof uuid",
      execute: ["authenticated"],
    });
    expect(parseSupabaseManifest(manifest)).toStrictEqual(manifest);
    expect(
      supabaseHookManifest(scopes, config({}), {}, policy).rls.plans,
    ).toBeUndefined();
  });
});

describe("plans in memberships and grantees", () => {
  const stable = { scope: "organization", id: "acme", roles: ["member"] };

  it("reads a plans list off a membership claim and drops what is not a string", () => {
    const read = readMemberships([
      { ...stable, plans: ["stable", 7, ""] },
      { ...stable, id: "other" },
    ]);
    expect(read.memberships.map((item) => item.plans)).toStrictEqual([
      ["stable"],
      undefined,
    ]);
  });

  it("validates the plans entry of the claim", () => {
    const isClaims = new Ajv2020({ strictRequired: false }).compile(
      PERMDOCK_CLAIMS_SCHEMA,
    );
    expect(isClaims({ memberships: [{ ...stable, plans: ["stable"] }] })).toBe(
      true,
    );
    expect(isClaims({ memberships: [{ ...stable, plans: "stable" }] })).toBe(
      false,
    );
  });

  const decide = (plans: readonly string[] | undefined, tenant = "acme") =>
    getPermDockSync(
      policy,
      subjectFromSupabase({
        sub: "u1",
        role: "authenticated",
        exp: 4_000_000_000,
        tenant_id: tenant,
        memberships: [
          {
            scope: "organization",
            id: "acme",
            roles: ["member"],
            ...(plans === undefined ? {} : { plans }),
          },
        ],
      }),
    );
  const horse = { id: "h", organization_id: "acme" };

  it("grants a plan() grantee from the active tenant's plans only", () => {
    expect(decide(["stable"]).can(permissions.horse.read, horse)).toBe(true);
    expect(decide(["retail"]).can(permissions.horse.read, horse)).toBe(false);
    expect(decide(undefined).can(permissions.horse.read, horse)).toBe(false);
    expect(
      reasonOf(decide(undefined).decide(permissions.horse.read, horse)),
    ).toBe("not-entitled");
    // The plans of a tenant that is not the active one grant nothing.
    expect(
      decide(["stable"], "elsewhere").can(permissions.horse.read, horse),
    ).toBe(false);
  });
});

describe("PD164", () => {
  it("names a plan grantee the policy does not declare, once per name", async () => {
    const undeclared = definePolicy(
      { permissions },
      {
        subject: () => null,
        grants: [
          allow(permissions.horse.read, { to: plan("pro") }),
          allow(permissions.horse.create, { to: [plan("pro"), plan("team")] }),
        ],
      },
    );
    const findings = await pd164({
      cwd: ".",
      config: { policy: "./policy.ts" },
      policy: () => Promise.resolve(undeclared),
    });
    expect(findings.map((item) => [item.code, item.target])).toStrictEqual([
      ["PD164", "pro"],
      ["PD164", "team"],
    ]);
    expect(findings[0]?.severity).toBe("info");
  });

  it("is silent when definePlans declares the name", async () => {
    expect(
      await pd164({
        cwd: ".",
        config: { policy: "./policy.ts" },
        policy: () => Promise.resolve(policy),
      }),
    ).toStrictEqual([]);
  });
});
