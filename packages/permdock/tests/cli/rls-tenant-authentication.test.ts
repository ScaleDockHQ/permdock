import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import {
  resolveTenantAuthentication,
  tenantAuthenticationSql,
} from "../../src/cli/rls/tenant-authentication.ts";

const rule = {
  table: "org_authentication",
  columns: { tenant: "org_id", aal: "aal", amr: "amr", maxAge: "max_age" },
};

function context(tenantAuthentication?: typeof rule): RlsSqlContext {
  // SAFETY: tenantAuthenticationSql reads only the schema and the rule.
  return {
    dialect: "supabase",
    schema: "permdock",
    ...(tenantAuthentication === undefined ? {} : { tenantAuthentication }),
  } as unknown as RlsSqlContext;
}

describe("rls.tenantAuthentication", () => {
  it("writes a filter that refuses a tenant whose rule the token misses", () => {
    const sql = tenantAuthenticationSql(context(rule), "m.org_id");
    expect(sql).toContain('"public"."org_authentication"');
    expect(sql).toContain("not exists");
    expect(sql).toContain("permdock_assurance_met");
  });

  it("writes nothing without the setting or a tenant to compare", () => {
    expect(tenantAuthenticationSql(context(), "m.org_id")).toBeUndefined();
    expect(tenantAuthenticationSql(context(rule), undefined)).toBeUndefined();
  });

  it("refuses an unreadable setting and a dialect without aal", () => {
    expect(() => resolveTenantAuthentication("x", "supabase")).toThrow(
      /rls.tenantAuthentication/u,
    );
    expect(() =>
      resolveTenantAuthentication({ table: "t", columns: {} }, "supabase"),
    ).toThrow(/columns.tenant/u);
    expect(() =>
      resolveTenantAuthentication(
        { table: "t", columns: { tenant: "id", other: "x" } },
        "supabase",
      ),
    ).toThrow(/other/u);
    expect(() => resolveTenantAuthentication(rule, "guc")).toThrow(/supabase/u);
    expect(resolveTenantAuthentication(rule, "supabase")).toBe(rule);
  });
});
