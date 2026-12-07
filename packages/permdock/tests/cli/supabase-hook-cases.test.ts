import { describe, expect, it } from "vitest";

import type { SqlMembershipSource } from "../../src/supabase/sources.ts";

import { activeFromSql } from "../../src/cli/supabase-hook/memberships.ts";
import {
  loadScopes,
  runSupabase,
  supabaseHookSql,
} from "../../src/cli/supabase-hook/supabase-hook.ts";
import { hookTeamReadersSql } from "../../src/cli/supabase-hook/teams.ts";
import {
  junctionMembershipSource,
  tableMembershipSource,
} from "../../src/supabase/index.ts";

const scopes = [
  { name: "organization", key: "organization_id" },
  { name: "customer", key: "customer_id", within: "organization" },
];

const io = { stdout: () => undefined, stderr: () => undefined };

const hookWith = (memberships: readonly SqlMembershipSource[]) => () =>
  supabaseHookSql(scopes, {
    policy: "p.ts",
    supabase: { hook: { memberships } },
  });

describe("supabase.hook.memberships", () => {
  it("defaults to the rls.memberships scope tables", () => {
    const { sql } = supabaseHookSql(scopes, {
      policy: "p.ts",
      rls: {
        memberships: {
          scopes: {
            organization: {
              table: "organization_members",
              user: "user_id",
              role: "role",
              columns: { organization: "organization_id" },
            },
          },
        },
      },
      supabase: { hook: {} },
    });
    expect(sql).toContain('from "public"."organization_members" m');
    expect(sql).toContain("memberships_for");
  });
});

describe("suspended_in_for with suspension on the sources", () => {
  const suspension = {
    users: { table: "profiles", id: "user_id", disabledAt: "disabled_at" },
    scopes: {
      organization: {
        table: "organizations",
        id: "id",
        disabledAt: "disabled_at",
      },
    },
  };
  const { sql } = supabaseHookSql(scopes, {
    policy: "p.ts",
    rls: { suspension },
    supabase: {
      hook: {
        memberships: [
          junctionMembershipSource({
            table: "organization_users",
            scope: "organization",
            id: "organization_id",
            roles: "role",
            disabledAt: "disabled_at",
            suspension,
          }),
        ],
      },
    },
  });
  const body = (name: string): string =>
    sql.slice(
      sql.indexOf(`create or replace function "permdock".${name}(`),
      sql.indexOf(`revoke execute on function "permdock".${name}(`),
    );
  const tenantFilter =
    '"organizations" s where s."id" = (pg_catalog.jsonb_populate_record';

  it("reads the rows of a suspended tenant that the source itself filters", () => {
    expect(body("memberships_for")).toContain(tenantFilter);
    expect(body("suspended_in_for")).not.toContain(tenantFilter);
    expect(body("suspended_in_for")).toContain("and not x.disabled");
    expect(body("suspended_in_for")).toContain(
      '"profiles" s where s."user_id"',
    );
  });

  it("lists tenants with only disabled membership rows in disabled_in", () => {
    const reader = body("disabled_in_for");
    expect(reader).toContain('(not (m."disabled_at" is null)) as disabled');
    expect(reader).not.toContain('and m."disabled_at" is null');
    expect(reader).toContain(
      'select 1 from "permdock".memberships_for(p_user, x.tenant) e',
    );
    expect(sql).toContain(
      'grant execute on function "permdock".disabled_in_for(uuid) to supabase_auth_admin;',
    );
    expect(sql).toContain(
      "claims := jsonb_set(claims, '{disabled_in}', suspended);",
    );
  });
});

describe(activeFromSql, () => {
  it("reads app_metadata, a table column or a mapped id column", () => {
    expect(activeFromSql(undefined, "organization")).toStrictEqual({
      sql: `claims -> 'app_metadata' ->> 'active_organization'`,
    });
    expect(
      activeFromSql("app.profiles.active_org", "organization"),
    ).toStrictEqual({
      sql: `(select a."active_org"::text from "app"."profiles" a where a."id" = v_active_user)`,
      userType: `"app"."profiles"."id"%type`,
    });
    expect(
      activeFromSql(
        { table: "profiles", column: "org", id: "user_id" },
        "organization",
      ),
    ).toStrictEqual({
      sql: `(select a."org"::text from "public"."profiles" a where a."user_id" = v_active_user)`,
      userType: `"public"."profiles"."user_id"%type`,
    });
  });

  it.each([
    ["app_metadata.bad-key", "unsafe app_metadata key 'bad-key'"],
    [
      "profiles",
      "--active-from must be app_metadata.<key> or <table>.<column>, got 'profiles'",
    ],
    [
      ".org",
      "--active-from must be app_metadata.<key> or <table>.<column>, got '.org'",
    ],
  ])("refuses %s", (spec, message) => {
    expect(() => activeFromSql(spec, "organization")).toThrow(message);
  });
});

describe("supabase.hook.memberships sources", () => {
  it("needs at least one source", () => {
    expect(hookWith([])).toThrow(
      "supabase.hook.memberships needs at least one tableMembershipSource, junctionMembershipSource or blockMembershipSource source",
    );
  });

  it("takes only tableMembershipSource, junctionMembershipSource and blockMembershipSource sources", () => {
    // SAFETY: a config written without the permdock/supabase helpers, which the check refuses.
    const plain = { table: "memberships" } as unknown as SqlMembershipSource;
    expect(hookWith([plain])).toThrow(
      "takes tableMembershipSource, junctionMembershipSource or blockMembershipSource sources from permdock/supabase",
    );
  });

  it("needs the declared scope name and every ancestor column", () => {
    const aliased = junctionMembershipSource({
      table: "contacts",
      scope: "team",
      within: { organization: "organization_id" },
      roles: ["contact"],
    });
    expect(
      hookWith([tableMembershipSource({ table: "memberships" }), aliased]),
    ).toThrow(
      "the contacts source names scope 'team', which the policy does not declare by that name",
    );
    const orphan = junctionMembershipSource({
      table: "contacts",
      scope: "customer",
      roles: ["contact"],
    });
    expect(hookWith([orphan])).toThrow(
      "the contacts source needs within columns for organization: a customer membership without every ancestor grants nothing",
    );
  });
});

describe("runSupabase dispatch", () => {
  it("prints help for an unknown area and needs a policy", async () => {
    const help = await runSupabase({
      cwd: ".",
      config: {},
      rest: ["hook", "drop"],
      check: false,
      io,
    });
    expect(help.code).toBe(2);
    expect(
      await runSupabase({
        cwd: ".",
        config: {},
        rest: ["hook", "generate"],
        check: false,
        io,
        schemas: "flyway",
      }),
    ).toStrictEqual({
      code: 2,
      output:
        "supabase --schemas must be pg-delta, migra, migrations (got flyway)",
    });
    await expect(loadScopes(".", {})).rejects.toThrow(
      "the supabaseHook plugin needs policy in permdock.config.ts",
    );
  });
});

describe("supabase.hook.api", () => {
  const hook = (api?: { schema?: string; prefix?: string }) =>
    supabaseHookSql(scopes, {
      policy: "p.ts",
      supabase: {
        hook: {
          memberships: [tableMembershipSource({ table: "memberships" })],
          ...(api === undefined ? {} : { api }),
        },
      },
    }).sql;

  it("writes no wrapper without the option and never grants service_role", () => {
    const sql = hook();
    expect(sql).not.toContain("permdock_subject_for");
    expect(sql).not.toContain("service_role");
  });

  it("writes the four wrappers in public with the default prefix", () => {
    const sql = hook({});
    expect(sql).toContain(
      `create or replace function "public"."permdock_subject_for"(p_user uuid)\nreturns jsonb`,
    );
    expect(sql).toContain(
      `as $$ select "permdock".subject_for(p_user) $$;\nrevoke execute on function "public"."permdock_subject_for"(uuid) from public, anon, authenticated;\ngrant execute on function "public"."permdock_subject_for"(uuid) to service_role;\ngrant execute on function "permdock".subject_for(uuid) to service_role;`,
    );
    expect(sql).toContain('grant usage on schema "permdock" to service_role;');
    const wrappers = sql
      .split("create or replace function ")
      .filter((chunk) => chunk.startsWith('"public"."permdock_'));
    expect(wrappers).toHaveLength(4);
    for (const wrapper of wrappers) {
      expect(wrapper).toContain("security invoker");
      expect(wrapper).not.toContain("security definer");
    }
    expect(sql).toContain(
      `create or replace function "public"."permdock_subject_for"(p_user uuid, p_tenant uuid)\nreturns jsonb`,
    );
    expect(sql).toContain(
      `as $$ select "permdock".subject_for(p_user, p_tenant) $$;\nrevoke execute on function "public"."permdock_subject_for"(uuid, uuid) from public, anon, authenticated;\ngrant execute on function "public"."permdock_subject_for"(uuid, uuid) to service_role;\ngrant execute on function "permdock".subject_for(uuid, uuid) to service_role;`,
    );
    expect(sql).toContain(
      `create or replace function "public"."permdock_members_of"(p_scope text, p_id text)`,
    );
    expect(sql).toContain(`select "permdock".members_of(p_scope, p_id)`);
    expect(sql).toContain(
      `create or replace function "public"."permdock_authz_version_for"(p_user uuid)\nreturns bigint`,
    );
  });

  it("honours the schema and the prefix", () => {
    const sql = hook({ schema: "api", prefix: "pd_" });
    expect(sql).toContain(`"api"."pd_subject_for"`);
    expect(sql).toContain(`"api"."pd_members_of"`);
    expect(sql).toContain(`"api"."pd_authz_version_for"`);
  });

  it("refuses a wrapper that would replace the function it wraps", () => {
    expect(() => hook({ schema: "permdock", prefix: "" })).toThrow(
      /would replace "permdock"\.subject_for/u,
    );
  });
});

describe("supabase.hook.teams", () => {
  const teams = {
    table: "team_members",
    user: "user_id",
    team: "team_id",
    tenant: "organization_id",
  };
  const hook = (claims?: Record<string, string>) =>
    supabaseHookSql(scopes, {
      policy: "p.ts",
      supabase: {
        hook: {
          teams,
          ...(claims === undefined ? {} : { claims }),
          memberships: [
            junctionMembershipSource({
              table: "organization_members",
              scope: "organization",
              id: "organization_id",
              roles: "role",
            }),
          ],
        },
      },
    });

  it("returns team_ids and the extra claims from subject_for for a stale token", () => {
    const { sql } = hook();
    const subjectFor = sql.slice(sql.indexOf("subject_for(p_user uuid)"));
    expect(subjectFor).toContain("into team_ids");
    expect(subjectFor).toContain("jsonb_set(claims, '{team_ids}', team_ids)");
    expect(subjectFor).toContain("'claims', case when claims");
  });

  it("writes a budgeted team_ids claim and clears it for a suspended user", () => {
    const { sql } = hook();
    expect(sql).toContain("team_ids jsonb := '[]'::jsonb;");
    expect(sql).toContain('"permdock"."member_team_ids_for"(uid, active)');
    expect(sql).toContain(
      "claims := jsonb_set(claims, '{team_ids_truncated}', 'true'::jsonb);",
    );
    expect(sql).toContain(
      "claims - 'attrs' - 'team_ids' - 'team_ids_truncated'",
    );
    expect(sql).not.toContain("permdock_auth_admin_read_teams");
    const bodyOf = (signature: string): string => {
      const start = sql.indexOf(signature);
      return sql.slice(start, sql.indexOf("$$;", start));
    };
    const hookBody = bodyOf('function "permdock".custom_access_token_hook');
    const subject = bodyOf("subject_for(p_user uuid)");
    for (const body of [hookBody, subject]) {
      expect(body).not.toContain("team_members");
      expect(body).not.toContain("organization_members");
      expect(body).toContain("memberships_for");
      expect(body).toContain("member_team_ids_for");
    }
  });

  it("orders the teams by id alone when the table has no tenant column", () => {
    const { sql } = supabaseHookSql(scopes, {
      policy: "p.ts",
      supabase: {
        hook: {
          teams: { table: "team_members", user: "user_id", team: "team_id" },
          memberships: [
            junctionMembershipSource({
              table: "organization_members",
              scope: "organization",
              id: "organization_id",
              roles: "role",
            }),
          ],
        },
      },
    });
    expect(sql).toContain('"permdock"."member_team_ids_for"(uid, active)');
    const hookBody = sql.slice(
      sql.indexOf('function "permdock".custom_access_token_hook'),
      sql.indexOf(
        "$$;",
        sql.indexOf('function "permdock".custom_access_token_hook'),
      ),
    );
    expect(hookBody).not.toContain("team_members");
    expect(sql).toContain(
      'on "public"."team_members"\n  referencing new table as permdock_new\n  for each statement execute function "permdock".permdock_bump_authz_version(\'user_id\')',
    );
  });

  describe("member_team_ids_of", () => {
    const teamsHook = (extraScopes: typeof scopes = []) =>
      supabaseHookSql([...scopes, ...extraScopes], {
        policy: "p.ts",
        supabase: {
          hook: {
            teams: { table: "team_members", user: "user_id", team: "team_id" },
            memberships: [
              junctionMembershipSource({
                table: "organization_members",
                scope: "organization",
                id: "organization_id",
                roles: "role",
              }),
            ],
          },
        },
      });

    it("reads roles, memberships, teams and the version in one statement and budgets them", () => {
      const { sql, manifest } = teamsHook();
      expect(sql).toContain("pdk_teams as (");
      expect(sql).toContain("pdk_version as (");
      expect(sql).toContain(
        "into held, kept, truncated, in_active, used, team_ids, ver;",
      );
      expect(sql).toContain("truncated or (select count(*) from pdk_ranked)");
      for (const name of ["roles", "team_ids", "authz_ver"]) {
        expect(manifest.claims).toContainEqual({
          name,
          source: "permdock",
          budget: true,
        });
      }
    });

    it("leaves the roles and the version out of the statement when the hook has neither", () => {
      const { sql, manifest } = supabaseHookSql(scopes, {
        policy: "p.ts",
        supabase: {
          hook: {
            roles: false,
            version: false,
            memberships: [
              junctionMembershipSource({
                table: "organization_members",
                scope: "organization",
                id: "organization_id",
                roles: "role",
              }),
            ],
          },
        },
      });
      expect(sql).toContain("select '[]'::jsonb as held");
      expect(sql).not.toContain("pdk_version");
      expect(sql).not.toContain("pdk_teams");
      expect(sql).toContain("into held, kept, truncated, in_active, used;");
      expect(manifest.claims.map((claim) => claim.name)).not.toContain(
        "authz_ver",
      );
    });

    it("calls a team scope's member_<scope>_ids_for with the active tenant and grants it", () => {
      const { sql, manifest } = supabaseHookSql(
        [...scopes, { name: "teams", key: "team_id", within: "organization" }],
        {
          policy: "p.ts",
          supabase: {
            hook: {
              teams: {
                table: "team_members",
                user: "user_id",
                team: "team_id",
              },
              memberships: [
                junctionMembershipSource({
                  table: "organization_members",
                  scope: "organization",
                  id: "organization_id",
                  roles: "role",
                }),
                junctionMembershipSource({
                  table: "team_members",
                  scope: "teams",
                  id: "team_id",
                  within: { organization: "organization_id" },
                  roles: "role",
                }),
              ],
            },
          },
        },
      );
      expect(sql).toContain(
        '"permdock"."member_teams_ids_for"(uid, active) as team(team_id)',
      );
      expect(sql).toContain(
        'grant execute on function "permdock".member_teams_ids_for(uuid, text) to supabase_auth_admin;',
      );
      expect(manifest.rls.helpers).toContainEqual(
        expect.objectContaining({
          name: "member_teams_ids_for",
          args: "p_user uuid, p_active text",
          execute: ["supabase_auth_admin"],
        }),
      );
    });

    it("lists the helpers and leaves the function bodies to rls generate", () => {
      const { sql, manifest } = teamsHook();
      expect(sql).not.toContain('function "permdock"."member_team_ids_of"');
      expect(manifest.helpers.functions).toContain("member_team_ids_of");
      expect(manifest.rls.helpers).toContainEqual({
        name: "member_team_ids_for",
        args: "p_user uuid, p_active text",
        returns: "setof uuid",
        execute: ["supabase_auth_admin"],
      });
      expect(manifest.rls.helpers).toContainEqual({
        name: "member_team_ids_of",
        args: "p_user uuid",
        returns: "setof uuid",
        execute: ["authenticated"],
      });
    });

    it("skips disabled rows, a suspended user and a suspended tenant, and orders the active tenant first", () => {
      const sql = hookTeamReadersSql({
        dialect: "supabase",
        scopes,
        tenantClaim: "tenant_id",
        gucPrefix: "app",
        hookTeams: {
          table: "team_members",
          user: "user_id",
          team: "team_id",
          tenant: "organization_id",
          disabledAt: "removed_at",
        },
        suspension: {
          users: { table: "profiles", id: "user_id", disabledAt: "banned_at" },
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
      expect(sql).toContain('    and t."removed_at" is null');
      expect(sql).toContain(
        `    and coalesce(p_user in (select s."user_id" from "public"."profiles" s where s."banned_at" is null), false)`,
      );
      expect(sql).toContain(
        `    and coalesce(t."organization_id" in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)`,
      );
      expect(sql).toContain(
        'order by (p_active is not null and t."organization_id"::text is not distinct from p_active) desc, t."team_id"',
      );
      expect(
        hookTeamReadersSql({
          dialect: "supabase",
          scopes: [],
          tenantClaim: "tenant_id",
          gucPrefix: "app",
          hookTeams: {
            table: "team_members",
            user: "user_id",
            team: "team_id",
          },
        }),
      ).toContain('order by t."team_id"');
    });

    it("grants member_team_ids_for to supabase_auth_admin only for an invoker hook", () => {
      const scopesFor = {
        dialect: "supabase" as const,
        scopes,
        tenantClaim: "tenant_id",
        gucPrefix: "app",
        hookTeams: { table: "team_members", user: "user_id", team: "team_id" },
      };
      const grant =
        'grant execute on function "permdock"."member_team_ids_for"(uuid, text) to supabase_auth_admin;';
      expect(
        hookTeamReadersSql({ ...scopesFor, hookSecurity: "invoker" }),
      ).toContain(grant);
      expect(hookTeamReadersSql(scopesFor)).toContain(grant);
      const definer = hookTeamReadersSql({
        ...scopesFor,
        hookSecurity: "definer",
      });
      expect(definer).not.toContain("supabase_auth_admin");
      expect(definer).toContain(
        'revoke execute on function "permdock"."member_team_ids_for"(uuid, text) from public, anon, authenticated;',
      );
      const { manifest } = supabaseHookSql(scopes, {
        policy: "p.ts",
        supabase: {
          hook: {
            security: "definer",
            teams: { table: "team_members", user: "user_id", team: "team_id" },
            memberships: [
              junctionMembershipSource({
                table: "organization_members",
                scope: "organization",
                id: "organization_id",
                roles: "role",
              }),
            ],
          },
        },
      });
      expect(manifest.rls.helpers).toContainEqual({
        name: "member_team_ids_for",
        args: "p_user uuid, p_active text",
        returns: "setof uuid",
        execute: [],
      });
    });

    it("filters a suspended user in the helpers reader and never compares auth.uid()", () => {
      const sql = hookTeamReadersSql({
        dialect: "supabase",
        scopes,
        tenantClaim: "tenant_id",
        gucPrefix: "app",
        suspension: {
          users: { table: "profiles", id: "id", disabledAt: "disabled_at" },
        },
        hookTeams: { table: "team_members", user: "user_id", team: "team_id" },
      });
      const reader = sql.slice(
        sql.indexOf('"member_team_ids_for"'),
        sql.indexOf('"member_team_ids_of"'),
      );
      expect(reader).toContain("disabled_at");
      expect(reader).not.toContain("auth.uid()");
      expect(sql).toContain(
        'grant execute on function "permdock"."member_team_ids_for"(uuid, text) to supabase_auth_admin;',
      );
      expect(sql).toContain(
        'where p_user = (select "permdock".permdock_user_id())',
      );
    });

    it("leaves it to rls generate when a team scope has memberships", () => {
      const { sql, manifest } = supabaseHookSql(
        [...scopes, { name: "team", key: "team_id", within: "organization" }],
        {
          policy: "p.ts",
          supabase: {
            hook: {
              teams: {
                table: "team_members",
                user: "user_id",
                team: "team_id",
              },
              memberships: [
                junctionMembershipSource({
                  table: "organization_members",
                  scope: "organization",
                  id: "organization_id",
                  roles: "role",
                }),
                junctionMembershipSource({
                  table: "team_members",
                  scope: "team",
                  id: "team_id",
                  roles: "role",
                  within: { organization: "organization_id" },
                }),
              ],
            },
          },
        },
      );
      expect(sql).not.toContain("for better-supabase's teamIdsOf");
      expect(
        manifest.rls.helpers.filter(
          (helper) => helper.name === "member_team_ids_of",
        ),
      ).toHaveLength(1);
    });
  });

  it("refuses team_ids as an extra claim name", () => {
    expect(() => hook({ team_ids: "public.team_claims" })).toThrow(
      "supabase.hook.claims names team_ids, which PermDock or Supabase Auth writes",
    );
  });
});

describe("subject_for(p_user, p_tenant)", () => {
  const source = junctionMembershipSource({
    table: "organization_members",
    scope: "organization",
    id: "organization_id",
    roles: "role",
  });
  const hook = (teams?: {
    table: string;
    user: string;
    team: string;
    tenant?: string;
  }) =>
    supabaseHookSql(scopes, {
      policy: "p.ts",
      supabase: {
        hook: {
          memberships: [source],
          ...(teams === undefined ? {} : { teams }),
        },
      },
    }).sql;
  const bodyOf = (sql: string, signature: string): string => {
    const start = sql.indexOf(signature);
    expect(start).toBeGreaterThan(-1);
    return sql.slice(start, sql.indexOf("$$;", start));
  };

  it("keeps the posture of the one-argument form and never grants a client role", () => {
    const sql = hook();
    const body = bodyOf(
      sql,
      'function "permdock".subject_for(p_user uuid, p_tenant uuid)',
    );
    expect(body).toContain("security definer");
    expect(body).toContain("set search_path = ''");
    expect(body).toContain(
      'from "permdock".memberships_for(uid, p_tenant::text) x',
    );
    expect(sql).toContain(
      'revoke execute on function "permdock".subject_for(uuid, uuid) from public, anon, authenticated;',
    );
    expect(sql).not.toContain("service_role");
  });

  it("filters the entries of one tenant inside the reader", () => {
    const sql = hook();
    const reader = bodyOf(
      sql,
      'function "permdock".memberships_for(p_user uuid, p_tenant text)',
    );
    expect(reader).toContain("where x.tenant = p_tenant");
    expect(sql).toContain(
      'revoke execute on function "permdock".memberships_for(uuid, text) from public, anon, authenticated;',
    );
  });

  it("restricts team_ids to the tenant, and drops them without a tenant column", () => {
    const withTenant = bodyOf(
      hook({
        table: "team_members",
        user: "user_id",
        team: "team_id",
        tenant: "organization_id",
      }),
      "subject_for(p_user uuid, p_tenant uuid)",
    );
    expect(withTenant).toContain('"organization_id"::text = p_tenant::text');
    const without = bodyOf(
      hook({ table: "team_members", user: "user_id", team: "team_id" }),
      "subject_for(p_user uuid, p_tenant uuid)",
    );
    expect(without).not.toContain("member_team_ids_for");
  });

  it("types the tenant parameter from rls.scopeTypes", () => {
    const { sql } = supabaseHookSql(scopes, {
      policy: "p.ts",
      rls: { scopeTypes: { organization: "text" } },
      supabase: { hook: { memberships: [source], api: {} } },
    });
    expect(sql).toContain('"permdock".subject_for(p_user uuid, p_tenant text)');
    expect(sql).toContain(
      '"public"."permdock_subject_for"(p_user uuid, p_tenant text)',
    );
  });
});
