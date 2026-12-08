import { PGlite } from "@electric-sql/pglite";
import { defineConfig, resolveConfig } from "better-supabase/config";
import { moduleLayout, renderBlocks } from "better-supabase/sql";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { authorizationProvider } from "permdock/better-supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { run } from "./support/cli-run.ts";
import { hookGenerate, rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/partners");

const P1 = "10000000-0000-4000-8000-000000000001";
const T1 = "20000000-0000-4000-8000-000000000001";
const T2 = "20000000-0000-4000-8000-000000000002";
const T3 = "20000000-0000-4000-8000-000000000003";
const PAT = "30000000-0000-4000-8000-000000000001";
const SAM = "30000000-0000-4000-8000-000000000002";
const UMA = "30000000-0000-4000-8000-000000000003";
const ROOT = "30000000-0000-4000-8000-000000000004";
const NEW_MEMBER = "30000000-0000-4000-8000-000000000005";
const SESS_1 = "50000000-0000-4000-8000-000000000001";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role service_role nologin;
create role supabase_auth_admin nologin;
create schema auth;
create table auth.users (id uuid primary key, email text);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
create function auth.role() returns text language sql stable as $$
  select auth.jwt() ->> 'role'
$$;
grant usage on schema auth to authenticated, anon, service_role;
grant execute on all functions in schema auth to authenticated, anon, service_role;
grant usage on schema public to authenticated, anon, service_role;
insert into auth.users (id, email) values
  ('${PAT}', 'pat@partner.test'),
  ('${SAM}', 'sam@partner.test'),
  ('${UMA}', 'uma@tenant.test'),
  ('${ROOT}', 'root@platform.test'),
  ('${NEW_MEMBER}', 'new@partner.test');

create table public.user_roles (
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null,
  primary key (user_id, role)
);
create table public.invoices (
  id uuid primary key,
  organization_id uuid not null,
  amount_cents integer not null default 1000
);
alter table public.invoices enable row level security;
`;

function blocksSql(
  manifest: string,
  catalog: string,
  dir: string,
): {
  readonly blocks: readonly {
    readonly path: string;
    readonly contents: string;
  }[];
  readonly provider: ReturnType<typeof authorizationProvider>;
} {
  const provider = authorizationProvider({ manifest, catalog });
  const config = resolveConfig(
    defineConfig({
      auth: { authorization: provider },
      blocks: {
        permissions: {
          model: "provider",
          roles: { org_owner: ["*"], org_member: [] },
        },
        organizations: {},
        impersonation: {
          options: {
            authorize: ["better_supabase.reseller_support_authorizer"],
            kinds: {
              reseller_support: {
                scoped: true,
                deny: { permissions: ["billing.manage", "invoice.create"] },
              },
            },
          },
        },
        partners: {
          options: {
            roles: ["partner_owner", "partner_admin", "partner_support"],
            permissions: {
              organizationRead: "partner.tenant.read",
              memberManage: "partner.member.manage",
              userImpersonate: "partner.user.impersonate",
            },
          },
        },
      },
    }),
    dir,
  );
  const layout = moduleLayout(config, undefined, undefined, undefined, {
    name: provider.name,
    scope: provider.tenantScope,
    scopes: provider.scopes.map((scope) => scope.name),
    idType: "uuid",
    functions: provider.functions,
    ...(provider.versions === undefined ? {} : { versions: provider.versions }),
  });
  return {
    provider,
    blocks: renderBlocks(
      ["permissions", "organizations", "impersonation", "partners"],
      layout,
    ).map((file) => ({ path: file.path, contents: file.contents })),
  };
}

describe("better-supabase 0.100.0 partners and impersonation 4 blocks over PermDock provider", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-bsb-partners-"));
  let lite: PGlite | undefined;

  beforeAll(async () => {
    // Copy the fixture's policy + a better-supabase-mode config into dir so
    // `rls.supportSessions: "better-supabase"` is exercised end-to-end.
    const policySrc = readFileSync(join(FIXTURE, "policy.ts"), "utf8");
    writeFileSync(join(dir, "policy.ts"), policySrc);
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `import { defineConfig } from "permdock/cli";
import { junctionMembershipSource } from "permdock/supabase";

export default defineConfig({
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    tables: {
      invoice: "invoices",
      billing: false,
      platform: false,
      tenant: false,
      member: false,
      user: false,
    },
    manages: {
      partner: {
        table: "better_supabase.organizations",
        column: "partner_id",
        columns: ["id", "name", "slug", "partner_id"],
      },
    },
    supportSessions: "better-supabase",
    suspension: {
      scopes: {
        organization: { table: "better_supabase.organizations", id: "id", disabledAt: "disabled_at" },
        partner: { table: "better_supabase.partners", id: "id", disabledAt: "disabled_at" },
      },
    },
  },
  supabase: {
    hook: {
      memberships: [
        junctionMembershipSource({
          scope: "organization",
          table: "better_supabase.memberships",
          user: "user_id",
          id: "organization_id",
          roles: "role",
        }),
        junctionMembershipSource({
          scope: "partner",
          table: "better_supabase.partner_members",
          user: "user_id",
          id: "partner_id",
          roles: "role",
          disabledAt: "disabled_at",
        }),
      ],
      roles: { table: "user_roles", user: "user_id", role: "role" },
    },
  },
});
`,
    );
    const sqlPath = join(dir, "rls.sql");
    const hookPath = join(dir, "hook.sql");
    const manifestPath = join(dir, "permdock.manifest.json");
    const catalogPath = join(dir, "permissions.catalog.json");

    const gen = await rlsGenerate(["--target", "sql", "--out", sqlPath], {
      cwd: dir,
    });
    if (gen.code !== 0) {
      throw new Error(`rls generate: ${gen.stdout}${gen.stderr}`);
    }
    const hook = await hookGenerate(["--out", hookPath], { cwd: dir });
    if (hook.code !== 0) {
      throw new Error(`hook generate: ${hook.stdout}${hook.stderr}`);
    }
    for (const argv of [
      ["catalog", "--out", catalogPath],
      ["supabase", "inspect", "--out", manifestPath],
    ]) {
      const res = await run(argv, { cwd: dir });
      if (res.code !== 0) {
        throw new Error(`${argv.join(" ")}: ${res.stdout}${res.stderr}`);
      }
    }

    const { blocks } = blocksSql(
      readFileSync(manifestPath, "utf8"),
      readFileSync(catalogPath, "utf8"),
      dir,
    );

    lite = new PGlite();
    await lite.exec(SETUP);
    // Apply better-supabase blocks with deferred function-body validation so
    // tables and better_supabase.* runtime helpers exist before PermDock's
    // helpers and triggers bind to them, then run PermDock's SQL with full
    // validation enabled.
    await lite.exec("set check_function_bodies = off;");
    for (const block of blocks) {
      if (!block.path.includes("supabase/schemas/")) {
        continue;
      }
      try {
        await lite.exec(
          block.contents.replaceAll("reset check_function_bodies;", ""),
        );
      } catch (error) {
        throw new Error(
          `better-supabase block ${block.path}: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      }
    }
    await lite.exec("set check_function_bodies = on;");
    try {
      await lite.exec(readFileSync(sqlPath, "utf8"));
      await lite.exec(readFileSync(hookPath, "utf8"));
    } catch (error) {
      const tables = await lite.query<{
        schemaname: string;
        tablename: string;
      }>(
        "select schemaname, tablename from pg_tables where schemaname not in ('pg_catalog', 'information_schema') order by 1, 2",
      );
      throw new Error(
        `permdock sql failed (${error instanceof Error ? error.message : String(error)}); tables: ${tables.rows.map((r) => `${r.schemaname}.${r.tablename}`).join(", ")}`,
        { cause: error },
      );
    }

    // Seed P1 managing T1 and T2, unmanaged T3, Pat/Sam/Uma/Root, and Sam's session.
    await lite.exec(`
      insert into better_supabase.partners (id, name, slug) values ('${P1}', 'Partner One', 'partner-one');
      insert into better_supabase.organizations (id, name, slug, partner_id) values
        ('${T1}', 'Tenant One', 'tenant-one', '${P1}'),
        ('${T2}', 'Tenant Two', 'tenant-two', '${P1}'),
        ('${T3}', 'Tenant Three', 'tenant-three', null);
      insert into better_supabase.partner_members (partner_id, user_id, role) values
        ('${P1}', '${PAT}', 'partner_owner'),
        ('${P1}', '${SAM}', 'partner_support');
      insert into better_supabase.memberships (organization_id, user_id, role) values
        ('${T1}', '${UMA}', 'org_owner'),
        ('${T3}', '${UMA}', 'org_owner');
      insert into public.user_roles (user_id, role) values
        ('${ROOT}', 'platform_admin');
      insert into better_supabase.support_sessions (
        id, admin_id, target_id, tenant_id, kind, tenant_scoped, grant_ref, reason, expires_at
      ) values (
        '${SESS_1}', '${SAM}', '${UMA}', '${T1}', 'reseller_support', true, 'partners/${P1}', 'support ticket', now() + interval '1 hour'
      );
    `);
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  const asUser = async <T>(
    claims: Record<string, unknown>,
    sql: string,
    role = "authenticated",
  ): Promise<readonly T[]> => {
    if (lite === undefined) throw new Error("PermDock: PGlite did not start");
    await lite.exec("begin");
    try {
      await lite.exec(`set local role ${role}`);
      await lite.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify({ role, ...claims }),
      ]);
      const result = await lite.query<T>(sql);
      return result.rows;
    } finally {
      await lite.exec("rollback");
    }
  };

  it("answers partner_can and partner_tenants from PermDock grants", async () => {
    const canRead = await asUser<{ ok: boolean }>(
      { sub: PAT },
      `select better_supabase.partner_can('${P1}'::uuid, 'partner.tenant.read') as ok`,
    );
    expect(canRead[0]?.ok).toBe(true);

    const tenants = await asUser<{ id: string }>(
      { sub: PAT },
      `select id from better_supabase.partner_tenants() order by id`,
    );
    expect(tenants.map((row) => row.id)).toStrictEqual([T1, T2]);
  });

  it("refuses add_partner_member for partner_owner when called by Pat, and raises authz_ver via versions.bump when adding partner_support", async () => {
    if (lite === undefined) throw new Error("PermDock: PGlite did not start");
    await expect(
      asUser(
        { sub: PAT },
        `select better_supabase.add_partner_member('${P1}'::uuid, '${NEW_MEMBER}'::uuid, 'partner_owner')`,
      ),
    ).rejects.toThrow(
      /insufficient_privilege|forbidden|denied|permission|assign/iu,
    );

    const before = (
      await lite.query<{ v: string }>(
        `select permdock.authz_version_for('${NEW_MEMBER}'::uuid)::text as v`,
      )
    ).rows[0]?.v;

    // Commit an add_partner_member call by Pat for partner_support
    await lite.exec("begin");
    await lite.exec("set local role authenticated");
    await lite.query("select set_config('request.jwt.claims', $1, true)", [
      JSON.stringify({ sub: PAT, role: "authenticated" }),
    ]);
    await lite.exec(
      `select better_supabase.add_partner_member('${P1}'::uuid, '${NEW_MEMBER}'::uuid, 'partner_support')`,
    );
    await lite.exec("commit");

    const after = (
      await lite.query<{ v: string }>(
        `select permdock.authz_version_for('${NEW_MEMBER}'::uuid)::text as v`,
      )
    ).rows[0]?.v;
    expect(Number(after)).toBeGreaterThan(Number(before));
  });

  it("denies keys in better-supabase deny.permissions and narrows to nothing after detach_tenant_partner ends Sam's session", async () => {
    if (lite === undefined) throw new Error("PermDock: PGlite did not start");
    const sessionClaims = {
      sub: UMA,
      act: {
        sub: SAM,
        kind: "support",
        session_id: SESS_1,
        session_kind: "reseller_support",
        tenant_id: T1,
        grant_ref: `partners/${P1}`,
      },
    };

    // Allowed key invoice.read sees only T1
    const beforeRead = await asUser<{ id: string }>(
      sessionClaims,
      `select permdock.permitted_organization_ids('invoice.read') as id`,
    );
    expect(beforeRead.map((row) => row.id)).toStrictEqual([T1]);

    // invoice.create is ONLY in better-supabase's deny.permissions (not PermDock's forbid)
    // and MUST still be denied by PermDock's helpers via support_kind_allows_permission!
    const deniedByBsb = await asUser<{ id: string }>(
      sessionClaims,
      `select permdock.permitted_organization_ids('invoice.create') as id`,
    );
    expect(deniedByBsb).toStrictEqual([]);

    // detach_tenant_partner ends Sam's support session on T1
    await lite.exec("begin");
    await lite.exec("set local role service_role");
    await lite.query("select set_config('request.jwt.claims', $1, true)", [
      JSON.stringify({ role: "service_role" }),
    ]);
    await lite.exec(
      `select better_supabase.detach_tenant_partner('${T1}'::uuid)`,
    );
    await lite.exec("commit");

    // Next statement: Sam's session is ended, so PermDock's helpers narrow to nothing
    const afterDetach = await asUser<{ id: string }>(
      sessionClaims,
      `select permdock.permitted_organization_ids('invoice.read') as id`,
    );
    expect(afterDetach).toStrictEqual([]);
  });
});
