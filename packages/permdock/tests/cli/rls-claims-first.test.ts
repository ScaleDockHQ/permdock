import path from "node:path";
import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type {
  PermDockConfig,
  RoleMap,
  RoleThrough,
} from "../../src/cli/types.ts";

import { runRlsGenerate } from "../../src/cli/rls/generate.ts";
import {
  forUserContext,
  grantBodies,
  helpersSql,
} from "../../src/cli/rls/helpers.ts";
import {
  junctionMembershipSource,
  tableMembershipSource,
} from "../../src/supabase/index.ts";

const scopes = [{ name: "org", key: "org_id" }];

const mapped = {
  table: "org_members",
  user: "user_id",
  role: "role",
  columns: { org: "org_id" },
} as const;

function ctx(extra: Partial<RlsSqlContext> = {}): RlsSqlContext {
  return {
    dialect: "supabase",
    scopes,
    tenantClaim: "tenant_id",
    gucPrefix: "app",
    authorize: "database",
    memberships: { scopes: { org: mapped } },
    ...extra,
  };
}

const helpers = (extra: Partial<RlsSqlContext> = {}) =>
  helpersSql(ctx(extra), [], { userRoles: false });

function fnBody(sql: string, name: string): string {
  const start = sql.indexOf(`create or replace function "permdock".${name}(`);
  return start === -1 ? "" : sql.slice(start, sql.indexOf("$$;", start));
}

function branches(body: string): readonly string[] {
  return body.split("\n  union\n");
}

describe("claims first helpers", () => {
  it("reads the stored version only when the hook keeps it", () => {
    const sql = helpers({ claimsFirst: true });
    expect(sql).toContain(
      'create or replace function "permdock".permdock_token_current()',
    );
    expect(fnBody(sql, "permdock_token_current")).toContain(
      "language plpgsql\nstable\nsecurity definer",
    );
    const body = fnBody(sql, "permdock_token_current");
    expect(body).toContain("to_jsonb(v.version) = (c.j -> 'authz_ver')");
    expect(body).toContain("memberships_truncated");
    expect(body).toContain(
      "jsonb_typeof(c.j -> 'memberships') in ('array', 'object')",
    );
    expect(body).toContain('from "permdock".permdock_authz_version v');
    expect(sql).toContain(
      'grant execute on function "permdock".permdock_token_current() to authenticated;',
    );
  });

  it("gives anon execute when rls.anonExecute is on", () => {
    const sql = helpersSql(ctx({ claimsFirst: true }), [], {
      userRoles: false,
      anonExecute: true,
    });
    expect(sql).toContain(
      'grant execute on function "permdock".permdock_token_current() to anon, authenticated;',
    );
  });

  it("reads the claim when current and the table when stale", () => {
    const body = fnBody(helpers({ claimsFirst: true }), "permitted_org_ids");
    const parts = branches(body);
    expect(parts).toHaveLength(2);
    expect(parts[0]).toContain("select (m ->> 'id')::uuid");
    expect(parts[0]).toContain(
      'and (select "permdock".permdock_token_current())',
    );
    expect(parts[0]).toContain("cross join lateral jsonb_array_elements(");
    expect(parts[0]).toContain("and m ->> 'scope' = 'org'");
    expect(parts[1]).toContain(
      'and not (select "permdock".permdock_token_current())',
    );
  });

  it("keeps the custom-role table branch in both paths", () => {
    const body = fnBody(
      helpers({
        claimsFirst: true,
        customRoles: { declared: ["admin"], assignable: [] },
      }),
      "permitted_org_ids",
    );
    const parts = branches(body);
    expect(parts).toHaveLength(3);
    expect(body).toContain("where p_grant = any(pdk_m.keys)");
    expect(body).not.toContain("permdock_custom_keys");
    expect(parts[2]).toContain("from pdk_m");
    expect(parts[2]).not.toContain("permdock_token_current");
  });

  it("does not read claims without claimsFirst", () => {
    const sql = helpers();
    expect(sql).not.toContain("permdock_token_current");
    expect(fnBody(sql, "permitted_org_ids")).not.toContain(
      "permdock_token_current",
    );
  });

  it("memoizes the ids for the rest of the statement", () => {
    const body = fnBody(helpers(), "permitted_org_ids");
    expect(body).toContain("language plpgsql");
    expect(body).toContain("language plpgsql\nvolatile\nsecurity definer");
    expect(body).toContain("v_ids uuid[];");
    expect(body).toContain(
      "v_claims text := coalesce(current_setting('request.jwt.claims', true), '');",
    );
    expect(body).toContain(
      "v_jwt jsonb := case when v_claims = '' then coalesce((select auth.jwt()), '{}'::jsonb) else v_claims::jsonb end;",
    );
    expect(body).toContain(
      "v_key text := 'permdock.m.' || 'org' || '.k' || (hashtext(p_grant) & 1023)::text;",
    );
    expect(body).toContain("v_disc text := md5(concat_ws('|',");
    expect(body).toContain("v_user,");
    expect(body).toContain("p_grant,");
    expect(body).toContain("coalesce(v_jwt ->> 'authz_ver', '')");
    expect(body).toContain(
      "coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0')",
    );
    expect(body).toContain("statement_timestamp()::text");
    expect(body).toContain("coalesce(v_jwt ->> 'session_id', '')");
    expect(body).toContain(
      "v_memo text := nullif(current_setting(v_key, true), '');",
    );
    expect(body).toContain(
      "if v_memo is not null and left(v_memo, 33) = v_disc || E'\\n' then",
    );
    expect(body).toContain(
      "return query select unnest(substr(v_memo, 34)::uuid[]);",
    );
    expect(body).toContain(
      "perform set_config(v_key, v_disc || E'\\n' || coalesce(v_ids::text, '{}'), true);",
    );
    expect(body).toContain("return query select unnest(v_ids);");
    // Only the fallback in v_jwt's declaration calls auth.jwt(), never the hit path.
    const hitPath = body.split("end if;")[0] ?? "";
    expect(hitPath.match(/\(select auth\.jwt\(\)\)/gu)).toHaveLength(1);
    expect(body).not.toContain("v_memo::jsonb");
    const memberBody = fnBody(helpers(), "member_org_ids");
    const memberHitPath = memberBody.split("end if;")[0] ?? "";
    expect(memberHitPath.match(/\(select auth\.jwt\(\)\)/gu)).toHaveLength(1);
    expect(memberHitPath.match(/md5\(v_claims\)/gu)).toHaveLength(1);
    expect(memberHitPath).not.toContain("permdock_user_id()");
  });

  it("bumps the memo generation on permission, custom-role and suspension writes", () => {
    const sql = helpers({
      customRoles: {
        declared: ["admin"],
        assignable: ["admin"],
        permissions: ["post.read"],
        manage: ["post.read"],
        table: { table: "roles", key: "name", tenant: "organization_id" },
      },
      suspension: {
        users: { table: "profiles", id: "user_id", disabledAt: "disabled_at" },
        scopes: {
          org: { table: "organizations", id: "id", disabledAt: "disabled_at" },
        },
      },
    });
    expect(sql).toContain(
      'create or replace function "permdock".permdock_bump_memo_generation()',
    );
    expect(sql).toContain(
      'create or replace function "permdock".permdock_memo_generation()',
    );
    expect(sql).toContain(
      'create trigger "permdock_memo_generation"\n  after insert or update or delete on "permdock"."role_permissions"',
    );
    expect(sql).toContain(
      'after insert or update or delete on "permdock"."custom_role_permissions"',
    );
    expect(sql).toContain(
      'after insert or update or delete on "permdock"."custom_role_includes"',
    );
    expect(sql).toContain(
      'after insert or update of "disabled_at" or delete on "public"."profiles"',
    );
    expect(sql).toContain(
      'after insert or update of "disabled_at" or delete on "public"."organizations"',
    );
    expect(sql).toContain(
      'after insert or update of "name", "organization_id" or delete on "public"."roles"',
    );
    expect(sql).not.toContain(
      'for each row execute function "permdock".permdock_memo_generation()',
    );
    expect(sql).toContain(
      'create trigger "permdock_memo_generation_truncate"\n  after truncate on "permdock"."role_permissions"\n  for each statement',
    );
    const view = helpers({ seeds: "view" });
    expect(view).not.toContain(
      'create trigger "permdock_memo_generation"\n  after insert or update or delete on "permdock"."role_permissions"',
    );
    expect(view).toContain(
      'after insert or update or delete on "public"."org_members"',
    );
  });

  it("bumps the memo generation on membership writes the helpers read", () => {
    const sql = helpers();
    expect(sql).toContain(
      'create trigger "permdock_memo_generation"\n  after insert or update or delete on "public"."org_members"\n  for each statement',
    );
    expect(sql).toContain(
      'create trigger "permdock_memo_generation_truncate"\n  after truncate on "public"."org_members"',
    );
    expect(sql).not.toMatch(/permdock_memo_generation" on "auth"\./u);
    expect(
      helpersSql(ctx({ authorize: "jwt" }), [], { userRoles: false }),
    ).not.toContain("permdock_memo_generation");
  });

  it("marks the custom-role write guards volatile when the helpers memoize", () => {
    const sql = helpers({
      customRoles: {
        declared: ["admin"],
        assignable: ["admin"],
        permissions: ["post.read"],
        manage: ["post.read"],
      },
    });
    expect(fnBody(sql, "permdock_custom_role_beyond")).toContain(
      "language plpgsql\nvolatile\nsecurity definer",
    );
    expect(fnBody(sql, "permdock_custom_role_guard")).toContain(
      "language plpgsql\nvolatile\nsecurity definer",
    );
  });

  it("does not memoize the _for helpers", () => {
    const forBody = grantBodies(forUserContext(ctx({ claimsFirst: true }))).ids(
      "org",
    );
    expect(forBody.memo).toBeUndefined();
    expect(forBody.sql).not.toContain("permdock_token_current");
    expect(forBody.sql).toContain("= p_user");
  });

  it("does not memoize or claim-read the set helpers", () => {
    const setBody = grantBodies({
      ...ctx({ claimsFirst: true }),
      grantSet: true,
    }).ids("org");
    expect(setBody.memo).toBeUndefined();
    expect(setBody.sql).not.toContain("permdock_token_current");
    expect(setBody.sql).toContain("rp.grant_key");
  });

  it("memoizes a plain database helper with its user, scope and type", () => {
    expect(grantBodies(ctx()).ids("org").memo).toStrictEqual({
      type: "uuid",
      scope: "org",
      user: '(select "permdock".permdock_user_id())',
    });
  });

  it("memoizes permitted_<scope>_ids_by_permission when rls.memo is enabled", async () => {
    const withMemo = await text({
      config: config({ rls: { memo: "permdock" } }),
    });
    const oneArgStart = withMemo.indexOf(
      'create or replace function "permdock".permitted_tenant_ids_by_permission(p_permission text)\n',
    );
    const oneArg = withMemo.slice(
      oneArgStart,
      withMemo.indexOf("$$;", oneArgStart),
    );
    expect(oneArg).toContain("language plpgsql\nvolatile\nsecurity definer");
    expect(oneArg).toContain("'permdock.m.' || 'by_perm_tenant'");
    expect(oneArg).not.toContain("parallel safe");

    const withoutMemo = await text({
      config: config({ rls: { memo: "none" } }),
    });
    const plainStart = withoutMemo.indexOf(
      'create or replace function "permdock".permitted_tenant_ids_by_permission(p_permission text)\n',
    );
    const plain = withoutMemo.slice(
      plainStart,
      withoutMemo.indexOf("$$;", plainStart),
    );
    expect(plain).toContain("language plpgsql\nstable\nsecurity definer");
    expect(plain).toContain("parallel safe");
    expect(plain).not.toContain("permdock.m.");
  });
});

const MINI = path.join(import.meta.dirname, "fixtures/mini-app/src/policy.ts");
const io = { stdout: () => undefined, stderr: () => undefined };

type Input = Parameters<typeof runRlsGenerate>[0];

const tenantTable = {
  table: "memberships",
  user: "user_id",
  role: "role",
  columns: { tenant: "org_id" },
} as const;

const tenantSource = junctionMembershipSource({
  table: "memberships",
  scope: "tenant",
  id: "org_id",
  roles: "role",
  user: "user_id",
});

const teamTable = {
  table: "team_members",
  user: "user_id",
  role: "role",
  columns: { tenant: "org_id", team: "team_id" },
} as const;

const teamSource = junctionMembershipSource({
  table: "team_members",
  scope: "team",
  id: "team_id",
  within: { tenant: "org_id" },
  roles: "role",
  user: "user_id",
});

function config(
  over: {
    readonly rls?: PermDockConfig["rls"];
    readonly hook?: NonNullable<PermDockConfig["supabase"]>["hook"];
  } = {},
): PermDockConfig {
  return {
    policy: MINI,
    rls: {
      memberships: { scopes: { tenant: tenantTable } },
      actions: { archive: "none", publish: "none" },
      ...over.rls,
    },
    supabase: { hook: { memberships: [tenantSource], ...over.hook } },
  };
}

function generate(over: Partial<Input> = {}) {
  const given = over.config;
  const { config: _config, ...rest } = over;
  return runRlsGenerate({
    cwd: import.meta.dirname,
    target: "sql",
    dialect: "supabase",
    authorize: "database",
    rbac: false,
    check: false,
    skipClosures: false,
    inlineFunctions: false,
    io,
    write: false,
    ...rest,
    config: {
      ...given,
      rls: { actions: { archive: "none", publish: "none" }, ...given?.rls },
    },
  });
}

async function text(over: Partial<Input> = {}): Promise<string> {
  const outcome = await generate(over);
  expect(outcome.code).toBe(0);
  return outcome.text;
}

describe("claims first gating", () => {
  it("turns on for a matching hook source", async () => {
    expect(await text({ config: config() })).toContain(
      "permdock_token_current",
    );
  });

  it("turns off without a hook, a version or a schema", async () => {
    expect(await text({ config: { policy: MINI } })).not.toContain(
      "permdock_token_current",
    );
    expect(
      await text({
        config: config({
          hook: { version: false, memberships: [tenantSource] },
        }),
      }),
    ).not.toContain("permdock_token_current");
    expect(
      await text({
        config: config({
          hook: { schema: "identity", memberships: [tenantSource] },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off when the hook has its own suspension", async () => {
    expect(
      await text({
        config: config({
          hook: {
            suspension: {
              users: {
                table: "profiles",
                id: "user_id",
                disabledAt: "disabled_at",
              },
            },
            memberships: [tenantSource],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off outside Supabase database mode or without a mapped table", async () => {
    expect(await text({ config: config(), dialect: "guc" })).not.toContain(
      "permdock_token_current",
    );
    expect(await text({ config: config(), authorize: "jwt" })).not.toContain(
      "permdock_token_current",
    );
    expect(
      await text({
        config: {
          policy: MINI,
          supabase: { hook: { memberships: [tenantSource] } },
        },
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off when the source reads another table", async () => {
    expect(
      await text({
        config: config({
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "other_members",
                scope: "tenant",
                id: "org_id",
                roles: "role",
                user: "user_id",
              }),
            ],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off when the user, id, via, expiry or suspension differ", async () => {
    const variants = [
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "org_id",
        roles: "role",
        user: "member_id",
      }),
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "tenant_id",
        roles: "role",
        user: "user_id",
      }),
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "org_id",
        roles: "role",
        user: "user_id",
        via: "contact",
      }),
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "org_id",
        roles: "role",
        user: "user_id",
        expiresAt: "expires_at",
      }),
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "org_id",
        roles: "role",
        user: "user_id",
        disabledAt: "disabled_at",
      }),
    ];
    for (const source of variants) {
      expect(
        await text({ config: config({ hook: { memberships: [source] } }) }),
      ).not.toContain("permdock_token_current");
    }
  });

  it("turns off when the role source differs", async () => {
    const variants = [
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "org_id",
        roles: "other_role",
        user: "user_id",
      }),
      junctionMembershipSource({
        table: "memberships",
        scope: "tenant",
        id: "org_id",
        roles: ["member"],
        user: "user_id",
      }),
    ];
    for (const source of variants) {
      expect(
        await text({ config: config({ hook: { memberships: [source] } }) }),
      ).not.toContain("permdock_token_current");
    }
  });

  it("turns off when a mapped scope has no scope column", async () => {
    expect(
      await text({
        config: config({
          rls: {
            memberships: {
              scopes: {
                tenant: { table: "memberships", user: "user_id", role: "role" },
              },
            },
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off when an ancestor column differs", async () => {
    expect(
      await text({
        config: config({
          rls: {
            memberships: {
              scopes: {
                tenant: tenantTable,
                team: {
                  ...teamTable,
                  columns: { tenant: "other_org_id", team: "team_id" },
                },
              },
            },
          },
          hook: { memberships: [tenantSource, teamSource] },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns on when both mapped scopes and ancestors match", async () => {
    expect(
      await text({
        config: config({
          rls: {
            memberships: { scopes: { tenant: tenantTable, team: teamTable } },
          },
          hook: { memberships: [tenantSource, teamSource] },
        }),
      }),
    ).toContain("permdock_token_current");
  });

  it("turns off for a guarded source", async () => {
    const guarded = tenantSource.guarded?.({
      table: "roles",
      tenant: "org_id",
      declared: ["admin"],
    });
    if (guarded === undefined) {
      throw new Error("expected a guarded source");
    }
    expect(
      await text({ config: config({ hook: { memberships: [guarded] } }) }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off for a table source that does not name one scope", async () => {
    expect(
      await text({
        config: config({
          hook: {
            memberships: [
              tableMembershipSource({
                table: "memberships",
                columns: {
                  scope: "scope",
                  id: "org_id",
                  user: "user_id",
                  role: "role",
                },
              }),
            ],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });
});

describe("claims first helper branches", () => {
  it("skips the tenant narrowing when rls.tenants is all", () => {
    const body = fnBody(
      helpers({ claimsFirst: true, tenants: "all" }),
      "permitted_org_ids",
    );
    expect(body).not.toContain("->> 'tenant_id'");
  });

  it("checks the active user once and filters a kept instance in the claim branch", () => {
    const body = fnBody(
      helpers({
        claimsFirst: true,
        suspension: {
          users: { table: "profiles", id: "id", disabledAt: "disabled_at" },
          scopes: {
            org: {
              table: "organizations",
              id: "id",
              disabledAt: "disabled_at",
              keep: ["post.write"],
            },
          },
        },
        ownership: { kinds: { admin: ["staff"] }, assigns: [], counted: [] },
        permission: "post.read",
      }),
      "permitted_org_ids",
    );
    expect(body).toContain(
      `and (select exists (select 1 from "public"."profiles" s where s."id" = (select "permdock".permdock_user_id()) and s."disabled_at" is null))`,
    );
    expect(body).toContain('from "public"."organizations" s');
    expect(body).toContain(
      "case r.role when 'admin' then coalesce(m ->> 'via', '') = any(array['staff']::text[]) else true end",
    );
  });

  it("drops the instance check when the suspension keeps the grant", () => {
    const body = fnBody(
      helpers({
        claimsFirst: true,
        suspension: {
          scopes: {
            org: {
              table: "organizations",
              id: "id",
              disabledAt: "disabled_at",
              keep: ["post.read"],
            },
          },
        },
        permission: "post.read",
      }),
      "permitted_org_ids",
    );
    expect(body).not.toContain("act_org");
    expect(body).toContain(
      'coalesce((m ->> \'id\')::uuid in (select s."id" from "public"."organizations" s where s."disabled_at" is null), false)',
    );
  });

  it("reads a nested instance id from the claim", () => {
    const body = fnBody(
      helpers({
        claimsFirst: true,
        scopes: [{ name: "tenant" }, { name: "team", within: "tenant" }],
        memberships: {
          scopes: {
            tenant: {
              table: "memberships",
              user: "user_id",
              role: "role",
              columns: { tenant: "tenant_id" },
            },
            team: {
              table: "team_members",
              user: "user_id",
              role: "role",
              columns: { tenant: "tenant_id", team: "team_id" },
            },
          },
        },
        suspension: {
          scopes: {
            tenant: { table: "tenants", id: "id", disabledAt: "disabled_at" },
          },
        },
      }),
      "permitted_team_ids",
    );
    expect(body).toContain("act_tenant");
    expect(body).toContain("m -> 'within' ->> 'tenant'");
  });

  it("checks a status-only user without an active list", () => {
    const body = fnBody(
      helpers({
        suspension: {
          users: { table: "profiles", id: "id", status: "status" },
        },
      }),
      "permitted_org_ids",
    );
    expect(body).toContain('act_user."status"::text = any(array[]::text[])');
  });

  it("filters kept rows on the source path", () => {
    const source = junctionMembershipSource({
      table: "org_members",
      scope: "org",
      id: "org_id",
      roles: "role",
      user: "user_id",
      suspension: {
        scopes: {
          org: {
            table: "organizations",
            id: "id",
            disabledAt: "disabled_at",
            keep: ["post.read"],
          },
        },
      },
    });
    const bare: RlsSqlContext = {
      dialect: "supabase",
      scopes,
      tenantClaim: "tenant_id",
      gucPrefix: "app",
      authorize: "database",
      sources: [source],
      suspension: { memberships: { keep: ["post.read"] } },
      permission: "post.read",
    };
    const body = fnBody(
      helpersSql(bare, [], { userRoles: false }),
      "permitted_org_ids",
    );
    expect(body).toContain("ms.keep");
  });

  it("puts no memo trigger on the role_permissions view", () => {
    const sql = helpersSql(ctx({ seeds: "view" }), [], { userRoles: false });

    expect(sql).toContain(
      'create or replace function "permdock".permdock_memo_generation()',
    );
    expect(sql).not.toMatch(/ on "permdock"\."role_permissions"/u);
  });

  it("writes an empty role_permissions view without seed rows", () => {
    const sql = helpersSql(ctx({ seeds: "view" }), [], { userRoles: false });
    expect(sql).toContain(
      "select null::text, null::text, null::text, null::text, null::text where false",
    );
  });

  it("writes each via helper once", () => {
    const via = {
      helper: "permitted_org_ids",
      key: "org_id",
      scope: "org",
      table: "public.projects",
      column: "org_id",
      id: "id",
      type: "uuid",
      hops: [
        {
          helper: "permitted_org_ids",
          table: "public.projects",
          column: "org_id",
          id: "id",
          type: "uuid",
          next: { kind: "scope", scope: "org" },
        },
      ],
    } as const;
    const sql = helpers({
      vias: { first: via, second: { ...via, table: "public.tasks" } },
    });
    expect(sql).toContain("-- rows of public.projects");
    expect(sql).not.toContain("-- rows of public.tasks");
  });
});

describe("claims first role and kind gating", () => {
  const roleConfig = (role: string | RoleMap | RoleThrough) =>
    config({
      rls: { memberships: { scopes: { tenant: { ...tenantTable, role } } } },
      hook: {
        memberships: [
          junctionMembershipSource({
            table: "memberships",
            scope: "tenant",
            id: "org_id",
            roles: role,
            user: "user_id",
          }),
        ],
      },
    });

  it("matches a role map", async () => {
    const role = { column: "kind", map: { admin: "owner", user: null } };
    expect(await text({ config: roleConfig(role) })).toContain(
      "permdock_token_current",
    );
  });

  it("turns off for a role map with other keys or values", async () => {
    const pairs: readonly (readonly [RoleMap, RoleMap])[] = [
      [
        { column: "kind", map: { admin: "owner" } },
        { column: "kind", map: { admin: "owner", user: null } },
      ],
      [
        { column: "kind", map: { admin: "owner" } },
        { column: "kind", map: { admin: "member" } },
      ],
    ];
    for (const [mappedRole, source] of pairs) {
      expect(
        await text({
          config: config({
            rls: {
              memberships: {
                scopes: { tenant: { ...tenantTable, role: mappedRole } },
              },
            },
            hook: {
              memberships: [
                junctionMembershipSource({
                  table: "memberships",
                  scope: "tenant",
                  id: "org_id",
                  roles: source,
                  user: "user_id",
                }),
              ],
            },
          }),
        }),
      ).not.toContain("permdock_token_current");
    }
  });

  it("matches a role through a roles table", async () => {
    const role = { through: "roles", on: { role_id: "id" }, column: "key" };
    expect(await text({ config: roleConfig(role) })).toContain(
      "permdock_token_current",
    );
  });

  it("turns off for another role table, reference or column", async () => {
    const pairs = [
      [
        { through: "roles", on: { role_id: "id" }, column: "key" },
        { through: "other_roles", on: { role_id: "id" }, column: "key" },
      ],
      [
        { through: "roles", on: { role_id: "role_id" }, column: "key" },
        { through: "roles", on: { role_id: "id" }, column: "key" },
      ],
      [
        { through: "roles", on: { role_id: "id" }, column: "name" },
        { through: "roles", on: { role_id: "id" }, column: "key" },
      ],
      [{ through: "roles", on: { role_id: "id" }, column: "key" }, "role"],
    ] as const;
    for (const [mappedRole, source] of pairs) {
      expect(
        await text({
          config: config({
            rls: {
              memberships: {
                scopes: { tenant: { ...tenantTable, role: mappedRole } },
              },
            },
            hook: {
              memberships: [
                junctionMembershipSource({
                  table: "memberships",
                  scope: "tenant",
                  id: "org_id",
                  roles: source,
                  user: "user_id",
                }),
              ],
            },
          }),
        }),
      ).not.toContain("permdock_token_current");
    }
  });

  it("matches several role columns", async () => {
    expect(
      await text({
        config: config({
          rls: {
            memberships: {
              scopes: {
                tenant: { ...tenantTable, role: ["role_a", "role_b"] },
              },
            },
          },
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "memberships",
                scope: "tenant",
                id: "org_id",
                roles: { sources: ["role_a", "role_b"] },
                user: "user_id",
              }),
            ],
          },
        }),
      }),
    ).toContain("permdock_token_current");
    expect(
      await text({
        config: config({
          rls: {
            memberships: {
              scopes: { tenant: { ...tenantTable, role: ["role_a"] } },
            },
          },
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "memberships",
                scope: "tenant",
                id: "org_id",
                roles: { sources: ["role_a", "role_b"] },
                user: "user_id",
              }),
            ],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
    expect(
      await text({
        config: config({
          rls: {
            memberships: {
              scopes: { tenant: { ...tenantTable, role: ["role_a", "other"] } },
            },
          },
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "memberships",
                scope: "tenant",
                id: "org_id",
                roles: { sources: ["role_a", "role_b"] },
                user: "user_id",
              }),
            ],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("turns off for one role column against several", async () => {
    expect(
      await text({
        config: config({
          rls: {
            memberships: {
              scopes: { tenant: { ...tenantTable, role: "role_a" } },
            },
          },
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "memberships",
                scope: "tenant",
                id: "org_id",
                roles: { sources: ["role_a", "role_b"] },
                user: "user_id",
              }),
            ],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });

  it("matches a fixed membership kind", async () => {
    const role = { ...tenantTable, via: { value: "staff" } };
    expect(
      await text({
        config: config({
          rls: { memberships: { scopes: { tenant: role } } },
          hook: {
            memberships: [
              junctionMembershipSource({
                table: "memberships",
                scope: "tenant",
                id: "org_id",
                roles: "role",
                user: "user_id",
                via: "staff",
              }),
            ],
          },
        }),
      }),
    ).toContain("permdock_token_current");
  });

  it("turns off for another kind, a column or a missing kind", async () => {
    const role = { ...tenantTable, via: { value: "staff" } } as const;
    const variants = [
      { role, via: "contact" },
      { role: { ...tenantTable, via: "staff" }, via: "staff" },
      { role, via: undefined },
      { role: tenantTable, via: "staff" },
    ] as const;
    for (const { role: mappedRole, via } of variants) {
      expect(
        await text({
          config: config({
            rls: { memberships: { scopes: { tenant: mappedRole } } },
            hook: {
              memberships: [
                junctionMembershipSource({
                  table: "memberships",
                  scope: "tenant",
                  id: "org_id",
                  roles: "role",
                  user: "user_id",
                  ...(via === undefined ? {} : { via }),
                }),
              ],
            },
          }),
        }),
      ).not.toContain("permdock_token_current");
    }
  });

  it("turns off when the hook source has no ancestor column", async () => {
    expect(
      await text({
        config: config({
          rls: {
            memberships: { scopes: { tenant: tenantTable, team: teamTable } },
          },
          hook: {
            memberships: [
              tenantSource,
              junctionMembershipSource({
                table: "team_members",
                scope: "team",
                id: "team_id",
                roles: "role",
                user: "user_id",
              }),
            ],
          },
        }),
      }),
    ).not.toContain("permdock_token_current");
  });
});
