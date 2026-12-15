import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import type { DoctorFiles } from "../../src/cli/shared/doctor-types.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { pd155, pd156 } from "../../src/cli/doctor/managed-tenants.ts";
import { buildContext } from "../../src/cli/rls/generate-context.ts";
import {
  generateOptions,
  isRefusal,
} from "../../src/cli/rls/generate-options.ts";
import { generateSql } from "../../src/cli/rls/generate-sql.ts";
import {
  supabaseHookManifest,
  supabaseHookSql,
} from "../../src/cli/supabase-hook/supabase-hook.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import {
  junctionMembershipSource,
  parseSupabaseManifest,
} from "../../src/supabase/index.ts";

const permissions = definePermissions({
  invoice: resource({
    actions: ["read", "create"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
  billing: resource({
    actions: ["manage"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
  partner: {
    tenant: resource({
      actions: ["read"],
      relations: { partner: { field: "partnerId", memberOf: "partner" } },
    }),
    member: resource({
      actions: ["manage"],
      relations: { partner: { field: "partnerId", memberOf: "partner" } },
    }),
    user: resource({
      actions: { impersonate: { interactiveOnly: true } },
      relations: { partner: { field: "partnerId", memberOf: "partner" } },
    }),
  },
});

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organizationId" },
    partner: {
      key: "partnerId",
      manages: "organization",
      support: {
        kind: "reseller_support",
        forbid: [permissions.billing.manage],
      },
    },
  },
  roles: [
    role(
      "org_member",
      [allow(permissions.invoice.read), allow(permissions.invoice.create)],
      { on: "organization" },
    ),
    role(
      "org_owner",
      [allow(permissions.invoice.read), allow(permissions.billing.manage)],
      { on: "organization" },
    ),
    role(
      "partner_owner",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.member.manage),
        allow(permissions.partner.user.impersonate),
      ],
      { on: "partner", assigns: ["partner_support"] },
    ),
    role(
      "partner_support",
      [
        allow(permissions.partner.tenant.read),
        allow(permissions.partner.user.impersonate),
      ],
      { on: "partner" },
    ),
  ],
  subject: () => null,
});

const baseConfig: PermDockConfig = {
  policy: "policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    tables: { invoice: "invoices", member: "partner_members" },
    manages: {
      partner: {
        table: "organizations",
        column: "partner_id",
        columns: ["id", "name", "slug", "partner_id"],
      },
    },
    supportSessions: { table: "support_sessions" },
    suspension: {
      scopes: {
        organization: {
          table: "organizations",
          id: "id",
          disabledAt: "disabled_at",
        },
        partner: { table: "partners", id: "id", disabledAt: "disabled_at" },
      },
    },
  },
  supabase: {
    hook: {
      memberships: [
        junctionMembershipSource({
          scope: "organization",
          table: "organization_users",
          user: "user_id",
          id: "organization_id",
          roles: "role",
        }),
        junctionMembershipSource({
          scope: "partner",
          table: "partner_members",
          user: "user_id",
          id: "partner_id",
          roles: "role",
          disabledAt: "disabled_at",
        }),
      ],
    },
  },
};

function memoryFiles(entries: Readonly<Record<string, string>>): DoctorFiles {
  return {
    exists: (path) => path in entries,
    read: (path) => entries[path] ?? "",
    list: () => [],
    isDirectory: () => false,
  };
}

function renderRlsSql(config: PermDockConfig): string {
  const input = {
    cwd: "/repo",
    config,
    target: "sql" as const,
    dialect: "supabase" as const,
    authorize: "database" as const,
    rbac: false,
    check: false,
    skipClosures: false,
    inlineFunctions: false,
    io: { stdout: () => {}, stderr: () => {} },
    write: false,
  };
  const options = generateOptions(input);
  if (isRefusal(options)) {
    throw new Error(options.refusal);
  }
  const built = buildContext(input, policy, options);
  if (isRefusal(built)) {
    throw new Error(built.refusal);
  }
  const generated = generateSql(input, policy, options, built, []);
  if (isRefusal(generated)) {
    throw new Error(generated.refusal);
  }
  return generated.text;
}

describe("managing-scope RLS, hook and manifest", () => {
  it("emits managed_organization_ids, managed_organization_rows and support-session helpers without adding partner branches to tenant tables", () => {
    const sql = renderRlsSql(baseConfig);
    expect(sql).toContain("managed_organization_ids(p_grant text)");
    expect(sql).toContain(
      "managed_organization_ids_for(p_user uuid, p_grant text)",
    );
    expect(sql).toContain("managed_organization_rows(p_grant text)");
    expect(sql).toContain(
      "jsonb_build_object('id', t.\"id\", 'name', t.\"name\", 'slug', t.\"slug\", 'partner_id', t.\"partner_id\")",
    );
    expect(sql).toContain("permdock_support_live()");
    expect(sql).toContain("permdock_support_tenant()");
    expect(sql).toContain("permdock_support_kind()");
    expect(sql).toContain("permdock_support_allows(p_grant text)");
    expect(sql).toContain('"reseller_support"');
    expect(sql).toContain('"billing.manage"');
    // No policy on tenant table `invoices` may call partner or managed helpers.
    const invoicePolicies = sql.match(
      /create policy "\w+"\n {2}on "public"\."invoices"[\s\S]*?;/gu,
    );
    expect(invoicePolicies?.length ?? 0).toBeGreaterThan(0);
    for (const stmt of invoicePolicies ?? []) {
      expect(stmt).not.toContain("managed_organization_ids");
      expect(stmt).not.toContain("permitted_partner_ids");
    }
  });

  it("delegates support helpers to better_supabase in better-supabase mode", () => {
    const sql = renderRlsSql({
      ...baseConfig,
      rls: { ...baseConfig.rls, supportSessions: "better-supabase" },
    });
    expect(sql).toContain("better_supabase.support_tenant_id()");
    expect(sql).toContain("better_supabase.support_session_kind()");
    expect(sql).toContain("better_supabase.support_session_live()");
    expect(sql).toContain(
      "better_supabase.support_kind_allows_permission(v_perm)",
    );
    expect(sql).toContain("permdock_support_live()");
    expect(sql).not.toContain('from "public"."support_sessions"');
  });

  it("orders partner memberships after active tenant and adds permdock_bump_authz_version_managed in hook.sql", () => {
    const scopes = scopeList(policy.scopes);
    const hook = supabaseHookSql(scopes, baseConfig).sql;
    expect(hook).toContain(
      "(x.entry ->> 'scope' = any(array['partner']::text[])) desc",
    );
    expect(hook).toContain("permdock_bump_authz_version_managed()");
    expect(hook).toContain("permdock_authz_version_managed_update");
    expect(hook).toContain('on "public"."organizations"');
  });

  it("writes additive v2 manifest fields that parseSupabaseManifest accepts", () => {
    const scopes = scopeList(policy.scopes);
    const manifest = supabaseHookManifest(scopes, baseConfig, {}, policy);
    const parsed = parseSupabaseManifest(manifest);
    expect(parsed.rls.scopes).toStrictEqual([
      { name: "organization", type: "uuid" },
      { name: "partner", type: "uuid", manages: "organization" },
    ]);
    expect(parsed.rls.supportSessions).toStrictEqual({
      table: "public.support_sessions",
    });
    expect(parsed.names.scopes["organization"]?.managedIds).toBe(
      "managed_organization_ids",
    );
    expect(parsed.names.scopes["organization"]?.managedRows).toBe(
      "managed_organization_rows",
    );
    expect(parsed.names.support).toStrictEqual({
      tenant: "permdock_support_tenant",
      kind: "permdock_support_kind",
      allows: "permdock_support_allows",
    });
    const helperNames = parsed.rls.helpers.map((h) => h.name);
    expect(helperNames).toContain("managed_organization_ids");
    expect(helperNames).toContain("managed_organization_ids_for");
    expect(helperNames).toContain("managed_organization_rows");
    expect(helperNames).toContain("permdock_support_live");
    expect(helperNames).toContain("permdock_support_tenant");
    expect(helperNames).toContain("permdock_support_kind");
    expect(helperNames).toContain("permdock_support_allows");
  });
});

describe("PD155: managing-scope helpers in tenant table policies", () => {
  it("flags managed_organization_ids, managed_organization_rows and permitted_partner_ids on a tenant table, and allows them on partner tables", async () => {
    const badSql = `
create policy invoices_partner_read on public.invoices
  for select to authenticated
  using (organization_id in (select permdock.managed_organization_ids('partner.tenant.read')));

create policy invoices_direct_partner on public.invoices
  for select to authenticated
  using (organization_id in (select permdock.permitted_partner_ids('partner.tenant.read')));

create policy partner_members_read on public.partner_members
  for select to authenticated
  using (partner_id in (select permdock.permitted_partner_ids('partner.member.manage')));
`;
    const cwd = "/repo";
    const file = "/repo/rls.sql";
    const findings = await pd155({
      cwd,
      config: { ...baseConfig, rls: { ...baseConfig.rls, out: "rls.sql" } },
      policy: () => Promise.resolve(policy),
      files: memoryFiles({ [file]: badSql }),
    });
    expect(findings).toHaveLength(2);
    expect(
      findings.every((f) => f.code === "PD155" && f.severity === "error"),
    ).toBe(true);
    expect(
      findings
        .map((f) => f.target ?? "")
        .toSorted((a, b) => a.localeCompare(b)),
    ).toStrictEqual([
      "public.invoices:invoices_direct_partner",
      "public.invoices:invoices_partner_read",
    ]);
  });

  it("clears a finding when a later drop policy removes the bad policy", async () => {
    const sql = `
create policy invoices_partner_read on public.invoices
  for select to authenticated
  using (organization_id in (select permdock.managed_organization_ids('partner.tenant.read')));
drop policy invoices_partner_read on public.invoices;
`;
    const findings = await pd155({
      cwd: "/repo",
      config: { ...baseConfig, rls: { ...baseConfig.rls, out: "rls.sql" } },
      policy: () => Promise.resolve(policy),
      files: memoryFiles({ "/repo/rls.sql": sql }),
    });
    expect(findings).toStrictEqual([]);
  });
});

describe("PD156: support-session liveness and forbid parity", () => {
  it("warns when support or rls.manages is configured without rls.supportSessions", async () => {
    const { supportSessions: _s, ...rlsWithoutSupport } = baseConfig.rls ?? {};
    const findings = await pd156({
      cwd: "/repo",
      config: { ...baseConfig, rls: rlsWithoutSupport },
      policy: () => Promise.resolve(policy),
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.code).toBe("PD156");
    expect(findings[0]?.severity).toBe("warning");
  });

  it("does not warn when rls.supportSessions is set to a table", async () => {
    const findings = await pd156({
      cwd: "/repo",
      config: baseConfig,
      policy: () => Promise.resolve(policy),
    });
    expect(findings).toStrictEqual([]);
  });

  it("warns in better-supabase mode when support.forbid differs from blocks.impersonation.options.kinds.<kind>.deny.permissions", async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-pd156-"));
    try {
      const cfgPath = join(dir, "better-supabase.config.mjs");
      writeFileSync(
        cfgPath,
        `export default { blocks: { impersonation: { options: { kinds: { reseller_support: { deny: { permissions: ["invoice.create"] } } } } } } };\n`,
      );
      const bsbConfig: PermDockConfig = {
        ...baseConfig,
        rls: { ...baseConfig.rls, supportSessions: "better-supabase" },
        betterSupabase: { config: "better-supabase.config.mjs" },
      };
      const mismatch = await pd156({
        cwd: dir,
        config: bsbConfig,
        policy: () => Promise.resolve(policy),
      });
      expect(mismatch).toHaveLength(1);
      expect(mismatch[0]?.code).toBe("PD156");
      expect(mismatch[0]?.message).toContain("billing.manage");
      expect(mismatch[0]?.message).toContain("invoice.create");

      const matchedPath = join(dir, "better-supabase.matched.mjs");
      writeFileSync(
        matchedPath,
        `export default { blocks: { impersonation: { options: { kinds: { reseller_support: { deny: { permissions: ["billing.manage"] } } } } } } };\n`,
      );
      const matched = await pd156({
        cwd: dir,
        config: {
          ...bsbConfig,
          betterSupabase: { config: "better-supabase.matched.mjs" },
        },
        policy: () => Promise.resolve(policy),
      });
      expect(matched).toStrictEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
