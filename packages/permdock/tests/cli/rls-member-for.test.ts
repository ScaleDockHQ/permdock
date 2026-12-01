import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { helpersSql } from "../../src/cli/rls/helpers.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { supabaseDatabaseManifest } from "../../src/cli/supabase-hook/emit/hook-sql.ts";
import { supabaseHookSql } from "../../src/cli/supabase-hook/supabase-hook.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  junctionMembershipSource,
  tableMembershipSource,
} from "../../src/supabase/index.ts";
import { policy } from "../fixtures/named-scopes.ts";

const scopes = scopeList(policy.scopes);
const sources = [
  tableMembershipSource({
    table: "memberships",
    columns: { expiresAt: "expires_at" },
  }),
  junctionMembershipSource({
    table: "customer_contacts",
    scope: "customer",
    within: { organization: "organization_id" },
    roles: ["contact"],
  }),
];
const base: RlsSqlContext = {
  dialect: "supabase",
  tenantClaim: "tenant_id",
  scopes,
  gucPrefix: "app",
  actions: { accept: "none", disable: "none", pay: "none" },
  tenantType: "text",
};

function helpers(ctx: RlsSqlContext): string {
  const compiled = compileGrants(policy, ctx, undefined, [], false);
  return helpersSql(ctx, compiled.rolePermissions, { userRoles: false });
}

/** The `create function ... $$;` block of `name`, through its revoke line. */
function fn(sql: string, name: string): string {
  const start = sql.indexOf(`create or replace function "permdock".${name}(`);
  if (start === -1) {
    return "";
  }
  const end = sql.indexOf("\n\n", start);
  return sql.slice(start, end === -1 ? undefined : end);
}

describe("member_<scope>_ids_for", () => {
  it("reads the membership sources for p_user in jwt mode", () => {
    const sql = helpers({ ...base, memberSources: sources });
    const organization = fn(sql, "member_organization_ids_for");
    expect(organization).toContain(
      "member_organization_ids_for(p_user uuid)\nreturns setof text\nlanguage plpgsql\nstable\nsecurity definer\ncost 1000\nset search_path = ''",
    );
    expect(organization).toContain('"public"."memberships"');
    expect(organization).toContain(
      'v_user_0 "public"."memberships"."user_id"%type := p_user;',
    );
    expect(organization).toContain('m."user_id" = v_user_0');
    expect(organization).toContain("coalesce(p_user::text, '') <> ''");
    expect(organization).toContain("expires_at");
    expect(organization).not.toContain("auth.uid()");
    expect(organization).not.toContain("auth.jwt()");
    expect(organization).toContain(
      'revoke execute on function "permdock".member_organization_ids_for(uuid) from public, anon, authenticated;',
    );
    expect(organization).toContain(`do $permdock$ begin
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'supabase_auth_admin') then
    grant usage on schema "permdock" to supabase_auth_admin;
    grant execute on function "permdock".member_organization_ids_for(uuid) to supabase_auth_admin;
  end if;
end
$permdock$;`);
    expect(organization).not.toMatch(/to (anon|authenticated)/u);
    expect(fn(sql, "member_customer_ids_for")).toContain(
      '"public"."customer_contacts"',
    );
    expect(fn(sql, "member_organization_ids")).toContain("auth.jwt()");
  });

  it("agrees with member_<scope>_ids() in database mode except for the user", () => {
    // Without the memo, which only member_<scope>_ids() carries.
    const ctx: RlsSqlContext = {
      ...base,
      authorize: "database",
      sources,
      memberSources: sources,
      noMemo: true,
    };
    const sql = helpers(ctx);
    const own = fn(sql, "member_organization_ids");
    const forUser = fn(sql, "member_organization_ids_for");
    const body = (text: string): string =>
      text.slice(text.indexOf("as $$"), text.indexOf("$$;"));
    expect(body(forUser)).toBe(
      body(own).replaceAll('(select "permdock".permdock_user_id())', "p_user"),
    );
  });

  it("reads a mapped memberships table", () => {
    const sql = helpers({
      ...base,
      memberships: {
        scopes: {
          organization: {
            table: "org_members",
            user: "user_id",
            role: "role",
            columns: { organization: "org_id" },
            expiresAt: "expires_at",
          },
        },
      },
    });
    const organization = fn(sql, "member_organization_ids_for");
    expect(organization).toContain('from "public"."org_members" m');
    expect(organization).toContain('where m."user_id" = p_user');
    expect(organization).toContain(
      'and (m."expires_at" is null or m."expires_at" > now())',
    );
    expect(fn(sql, "member_customer_ids_for")).toContain(
      "where false -- no customer memberships table configured",
    );
  });

  it("applies user and instance suspension to p_user", () => {
    const sql = helpers({
      ...base,
      memberSources: sources,
      suspension: {
        users: { table: "profiles", id: "id", disabledAt: "disabled_at" },
        scopes: {
          organization: {
            table: "organizations",
            id: "id",
            status: "status",
            active: ["active"],
          },
        },
      },
    });
    const organization = fn(sql, "member_organization_ids_for");
    expect(organization).toContain(
      'coalesce(p_user in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false)',
    );
    expect(organization).toContain('"public"."organizations" s');
  });

  it("returns no rows for a scope without a source when another scope has one", () => {
    const sql = helpers({
      ...base,
      memberSources: [
        junctionMembershipSource({
          table: "organization_memberships",
          scope: "organization",
          roles: ["member"],
        }),
      ],
    });
    expect(fn(sql, "member_organization_ids_for")).toContain(
      '"public"."organization_memberships"',
    );
    expect(fn(sql, "member_customer_ids_for")).toContain(
      "where false -- no customer memberships table configured",
    );
    const manifest = supabaseDatabaseManifest(
      scopes,
      {
        rls: {
          authorize: "database",
          membershipSources: [
            junctionMembershipSource({
              table: "organization_memberships",
              scope: "organization",
              roles: ["member"],
            }),
          ],
        },
      },
      {},
    );
    expect(
      manifest.rls.helpers.find(
        (helper) => helper.name === "member_customer_ids_for",
      )?.args,
    ).toBe("p_user uuid");
  });

  it("is not generated without a source or table, or outside Supabase", () => {
    expect(helpers(base)).not.toContain("_ids_for");
    expect(
      helpers({ ...base, dialect: "neon", memberSources: sources }),
    ).not.toContain("_ids_for");
  });
});

describe("member_<scope>_ids_of", () => {
  const teamScopes = scopeList([
    { name: "organization", key: "organization_id" },
    { name: "team", key: "team_id", within: "organization" },
  ]);
  const teamSources = [
    tableMembershipSource({ table: "memberships" }),
    junctionMembershipSource({
      table: "team_members",
      scope: "team",
      within: { organization: "organization_id" },
      roles: ["member"],
    }),
  ];

  it("returns member_<scope>_ids_for(p_user) for the caller only, executable by authenticated", () => {
    const sql = helpers({
      ...base,
      scopes: teamScopes,
      memberSources: teamSources,
    });
    const team = fn(sql, "member_team_ids_of");
    expect(team).toContain(
      "member_team_ids_of(p_user uuid)\nreturns setof text\nlanguage plpgsql\nstable\nsecurity definer\ncost 1000\nset search_path = ''\nas $$\n#variable_conflict use_column\nbegin\n  return query\n",
    );
    expect(team).toContain(
      'from "permdock".member_team_ids_for(p_user) as m(id)\n  where p_user = (select "permdock".permdock_user_id())',
    );
    expect(team).toContain(
      'revoke execute on function "permdock".member_team_ids_of(uuid) from public, anon;\ngrant execute on function "permdock".member_team_ids_of(uuid) to authenticated;',
    );
  });

  it("is generated only for a team scope with member_<scope>_ids_for", () => {
    expect(
      helpers({ ...base, scopes: teamScopes, memberSources: teamSources }),
    ).not.toContain("member_organization_ids_of");
    expect(helpers({ ...base, memberSources: sources })).not.toContain(
      "_ids_of(",
    );
    expect(helpers({ ...base, scopes: teamScopes })).not.toContain(
      "member_team_ids_of",
    );
  });

  it("is listed in the manifest for authenticated", () => {
    const { manifest } = supabaseHookSql(
      teamScopes,
      { supabase: { hook: { memberships: teamSources } } },
      {},
    );
    expect(manifest.helpers.functions).toContain("member_team_ids_of");
    expect(manifest.helpers.functions).not.toContain(
      "member_organization_ids_of",
    );
  });
});

describe("the hook grants for member_<scope>_ids_for", () => {
  const features = { features: "billing.feature_claims" };
  const config = (
    rls: PermDockConfig["rls"],
    claims: Readonly<Record<string, string>> = features,
  ): PermDockConfig => ({
    ...(rls === undefined ? {} : { rls }),
    supabase: { hook: { memberships: sources, claims } },
  });

  it("grants nothing on them without hook.claims, and the manifest lists the role the helpers grant", () => {
    const { grants, manifest } = supabaseHookSql(
      scopes,
      config(undefined, {}),
      {},
      "grants.sql",
    );
    expect(grants).not.toContain("_ids_for");
    expect(manifest.helpers.functions).toContain("member_organization_ids_for");
    expect(
      manifest.rls?.helpers.find(
        (helper) => helper.name === "member_organization_ids_for",
      )?.execute,
    ).toStrictEqual(["supabase_auth_admin"]);
  });

  it("grants supabase_auth_admin execute on each generated helper", () => {
    const { grants, sql, manifest } = supabaseHookSql(
      scopes,
      config(undefined),
      {},
      "grants.sql",
    );
    expect(grants).toContain(
      'grant execute on function "permdock".member_organization_ids_for(uuid) to supabase_auth_admin;',
    );
    expect(grants).toContain(
      'grant execute on function "permdock".member_customer_ids_for(uuid) to supabase_auth_admin;',
    );
    expect(sql).not.toContain("member_organization_ids_for");
    expect(
      manifest.rls?.helpers.find(
        (helper) => helper.name === "member_organization_ids_for",
      )?.execute,
    ).toStrictEqual(["supabase_auth_admin"]);
  });

  it("puts them in the hook file without --grants-out, with usage on the helper schema", () => {
    const { sql } = supabaseHookSql(scopes, config({ schema: "authz" }), {
      schema: "public",
    });
    expect(sql).toContain(
      'grant usage on schema "authz" to supabase_auth_admin;',
    );
    expect(sql).toContain(
      'grant execute on function "authz".member_organization_ids_for(uuid) to supabase_auth_admin;',
    );
  });

  it("lists the role in the manifest of a project without a hook", () => {
    const manifest = supabaseDatabaseManifest(
      scopes,
      { rls: { authorize: "database", membershipSources: sources } },
      {},
    );
    expect(
      manifest.rls.helpers.find(
        (helper) => helper.name === "member_organization_ids_for",
      )?.execute,
    ).toStrictEqual(["supabase_auth_admin"]);
  });

  it("describes a constant via of a mapped table as a value", () => {
    const { manifest } = supabaseHookSql(
      scopes,
      config({
        memberships: {
          scopes: {
            organization: {
              table: "staff_members",
              user: "user_id",
              role: "role",
              columns: { organization: "org_id" },
              via: { value: "staff" },
            },
          },
        },
      }),
    );
    const staff = manifest.rls?.memberships?.find(
      (entry) => entry.table === "public.staff_members",
    );
    expect(staff?.via).toStrictEqual({ value: "staff" });
    expect(staff?.columns).toStrictEqual(["user_id", "org_id", "role"]);
  });
});
