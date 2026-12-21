import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { permissionHelpersSql } from "../../src/cli/rls/permission-keys.ts";
import { shimGrants } from "../../src/cli/rls/shims.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  breakGlass,
  definePermissions,
  definePolicy,
  deny,
  principal,
  resource,
  role,
} from "../../src/index.ts";
import { tableMembershipSource } from "../../src/supabase/index.ts";

const permissions = definePermissions(
  {
    invoice: resource({
      id: "id",
      actions: ["read", "void"],
      relations: { org: { field: "orgId", memberOf: "tenant" } },
    }),
  },
  { renamed: { "bill.read": "invoice.read" } },
);

const policy = definePolicy(permissions, {
  roles: [
    role(
      "admin",
      [allow([permissions.invoice.read, permissions.invoice.void])],
      { on: "tenant" },
    ),
    role(
      "clerk",
      [allow(permissions.invoice.read, { where: { ownerId: principal.id } })],
      { on: "tenant" },
    ),
    role("auditor", [deny(permissions.invoice.void)], { on: "tenant" }),
    role("operator", [
      breakGlass(permissions.invoice.void, { requires: { reason: true } }),
    ]),
  ],
  scopes: { tenant: { key: "orgId" } },
  // SAFETY: SQL generation never calls the subject mapper; only the grants are read.
  subject: (user: unknown) => user as never,
});

const base: RlsSqlContext = {
  dialect: "supabase",
  tenantClaim: "tenant_id",
  scopes: scopeList(policy.scopes),
  gucPrefix: "app",
  actions: { void: "none" },
  tenantType: "text",
};

function sql(ctx: RlsSqlContext): string {
  const compiled = compileGrants(policy, ctx, undefined, [], false);
  const renamed = { "bill.read": "invoice.read" };
  return permissionHelpersSql(
    ctx,
    shimGrants(compiled.rolePermissions, compiled.conditionedKeys, renamed),
    renamed,
    false,
  );
}

/** The rows of the `permission_keys` view, one line per row. */
function keyRows(text: string): readonly string[] {
  const start = text.indexOf(
    'create or replace view "permdock".permission_keys',
  );
  const body = text.slice(start, text.indexOf(";", start));
  return body
    .split("\n")
    .filter((line) => line.startsWith("    ('"))
    .map((line) => line.trim().replace(/,$/u, ""));
}

describe("permission-key helpers", () => {
  it("maps a permission key to its unconditional allows and every deny, and its conditioned keys apart", () => {
    const text = sql(base);
    expect(text).toContain(
      "false as assured, null::text[] as acr, null::text[] as amr, null::integer as max_age",
    );
    expect(keyRows(text)).toStrictEqual([
      "('invoice.read', 'tenant', 'allow', 'invoice.read#1', false)",
      "('invoice.read', 'tenant', 'allow', 'invoice.read#2', true)",
      "('invoice.void', 'tenant', 'allow', 'invoice.void#1', false)",
      "('invoice.void', 'tenant', 'deny', 'invoice.void#2', false)",
    ]);
    expect(text).toContain(
      'grant select on table "permdock".permission_keys to authenticated;',
    );
    expect(text).toContain(
      `coalesce('{"bill.read":"invoice.read"}'::jsonb ->> p_permission, p_permission)`,
    );
    expect(text).toContain(
      '"permdock".permitted_tenant_ids_by_permission(p_permission text)\nreturns setof text',
    );
    expect(text).toContain(
      'grant execute on function "permdock".permdock_has_permission(text) to authenticated;',
    );
    expect(text).toContain(
      '"permdock".permitted_tenant_ids_by_permission(p_permission text, p_conditioned boolean)\nreturns setof text',
    );
    expect(text).toContain(
      `select g.grant_key from "permdock".grant_keys(p_permission, 'tenant', 'conditioned-allow') g(grant_key)\n    where p_conditioned`,
    );
    expect(text).not.toContain("_for(p_user");
  });

  it("writes grant_keys in PL/pgSQL so a session parses the permission map once", () => {
    expect(sql(base)).toContain(
      `"permdock".grant_keys(p_permission text, p_scope text, p_effect text default 'allow')\nreturns setof text\nlanguage plpgsql`,
    );
  });

  it("adds the forms for a named user in database mode, which no client role may run", () => {
    const text = sql({ ...base, authorize: "database" });
    expect(text).toContain(
      '"permdock".permitted_tenant_ids_by_permission_for(p_user uuid, p_permission text)',
    );
    expect(text).not.toContain(
      "permitted_tenant_ids_for(p_user, g.grant_key) a(id)",
    );
    expect(text).toContain("  pdk_i(id, grant_key) as materialized (");
    expect(text).toContain(
      'revoke execute on function "permdock".permdock_has_permission_for(uuid, text) from public, anon, authenticated;',
    );
    // Both caller overloads memoise under database mode; _for stays unmemoised.
    const oneArgStart = text.indexOf(
      'create or replace function "permdock".permitted_tenant_ids_by_permission(p_permission text)\n',
    );
    const oneArg = text.slice(oneArgStart, text.indexOf("$$;", oneArgStart));
    expect(oneArg).toContain("language plpgsql\nvolatile\nsecurity definer");
    expect(oneArg).toContain("'permdock.m.' || 'by_perm_tenant'");
    expect(oneArg).toContain("v_memo_key text := coalesce(p_permission, '');");
    expect(oneArg).not.toContain("parallel safe");

    const twoArgStart = text.indexOf(
      'create or replace function "permdock".permitted_tenant_ids_by_permission(p_permission text, p_conditioned boolean)\n',
    );
    const twoArg = text.slice(twoArgStart, text.indexOf("$$;", twoArgStart));
    expect(twoArg).toContain("language plpgsql\nvolatile\nsecurity definer");
    expect(twoArg).toContain("'permdock.m.' || 'by_perm_c_tenant'");
    expect(twoArg).toContain(
      "v_memo_key text := coalesce(p_permission, '') || '|' || coalesce(p_conditioned, false)::text;",
    );
    expect(twoArg).not.toContain("parallel safe");

    const forStart = text.indexOf(
      'create or replace function "permdock".permitted_tenant_ids_by_permission_for(p_user uuid, p_permission text)\n',
    );
    const forFn = text.slice(forStart, text.indexOf("$$;", forStart));
    expect(forFn).toContain("language plpgsql\nstable\nsecurity definer");
    expect(forFn).not.toContain("permdock.m.");

    // With noMemo: true, both caller overloads stay stable and parallel safe.
    const unmemoised = sql({ ...base, authorize: "database", noMemo: true });
    const unmemoStart = unmemoised.indexOf(
      'create or replace function "permdock".permitted_tenant_ids_by_permission(p_permission text)\n',
    );
    const unmemoOne = unmemoised.slice(
      unmemoStart,
      unmemoised.indexOf("$$;", unmemoStart),
    );
    expect(unmemoOne).toContain("language plpgsql\nstable\nsecurity definer");
    expect(unmemoOne).toContain("parallel safe");
    expect(unmemoOne).not.toContain("permdock.m.");
  });

  it("lists the keys held on one instance with one set-based query per variant", () => {
    const keysFn = (text: string, params: string): string => {
      const head = `"permdock".permitted_tenant_permission_keys${params}`;
      const start = text.indexOf(`create or replace function ${head}`);
      return start === -1 ? "" : text.slice(start, text.indexOf("$$;", start));
    };
    const table = {
      table: "org_members",
      user: "user_id",
      role: "role",
      tenant: "org_id",
    };
    const custom = {
      declared: ["admin", "auditor", "clerk", "operator"],
      assignable: ["admin"],
    };
    const apiKeys = {
      claim: "api_key",
      scopes: "scopes",
      tenant: "tenant",
      roles: "roles",
      serviceRoles: [],
    };
    const database = sql({
      ...base,
      authorize: "database",
      memberships: { scopes: { tenant: table } },
      customRoles: custom,
      apiKeys,
    });
    const filtered = keysFn(database, "(p_id text, p_keys text[])");
    expect(filtered).toContain("set jit = off");
    expect(filtered).toContain(
      `from "permdock".permission_keys k\n    where not k.conditioned and k.scope in ('global', 'tenant')`,
    );
    expect(filtered).toContain(
      `where p_keys is null or pdk_m.key in (select coalesce('{"bill.read":"invoice.read"}'::jsonb ->> k.key, k.key) from pg_catalog.unnest(p_keys) k(key))`,
    );
    expect(filtered).toContain(") ck(grant_key)");
    expect(filtered).toContain("permdock_api_key_allows(g.grant_key)");
    expect(filtered).toContain("permdock_api_key_allows(ids.grant_key)");
    expect(filtered).not.toMatch(/\bp_grant\b/u);
    expect(keysFn(database, "(p_id text)")).toContain(
      'select "permdock".permitted_tenant_permission_keys(p_id, null::text[])',
    );
    expect(
      keysFn(database, "_for(p_user uuid, p_id text, p_keys text[])"),
    ).toContain(") ck(grant_key)");
    const jwt = keysFn(
      sql({ ...base, authorize: "jwt", customRoles: custom }),
      "(p_id text, p_keys text[])",
    );
    expect(jwt).toContain(
      "cross join lateral (select m -> 'grants' -> r.role as g) cg",
    );
    expect(jwt).toContain("-> 'role_grants'");
    expect(jwt).not.toMatch(/\bp_grant\b/u);
    const sources = keysFn(
      sql({
        ...base,
        authorize: "database",
        sources: [tableMembershipSource({ table: "memberships" })],
        customRoles: custom,
      }),
      "(p_id text, p_keys text[])",
    );
    expect(sources).toContain("select (ms.id)::text, ck.grant_key");
    expect(
      keysFn(
        permissionHelpersSql(base, new Map(), {}, false),
        "(p_id text, p_keys text[])",
      ),
    ).toContain("  select null::text where false");
    expect(sources).not.toMatch(/\bp_grant\b/u);
  });

  it("reads the grant keys of a permission before it expands the memberships, with or without custom roles", () => {
    const fnOf = (text: string, head: string): string => {
      const start = text.indexOf(
        `create or replace function "permdock".${head}`,
      );
      expect(start).toBeGreaterThan(-1);
      return text.slice(start, text.indexOf("$$;", start));
    };
    const wanted = "(select pdk_f.keys from pdk_f)::text[]";
    const memberships = {
      scopes: {
        tenant: {
          table: "org_members",
          user: "user_id",
          role: "role",
          columns: { tenant: "org_id" },
        },
      },
    };
    const custom = {
      declared: ["admin", "auditor", "clerk", "operator"],
      assignable: ["admin"],
    };
    const variants = {
      database: { ...base, authorize: "database", memberships },
      custom: {
        ...base,
        authorize: "database",
        memberships,
        customRoles: custom,
      },
      jwt: { ...base, authorize: "jwt", customRoles: custom },
      view: {
        ...base,
        authorize: "database",
        memberships,
        customRoles: custom,
        seeds: "view",
      },
    } satisfies Record<string, RlsSqlContext>;
    for (const [name, ctx] of Object.entries(variants)) {
      const text = sql(ctx);
      const heads = [
        "permitted_tenant_ids_by_permission(p_permission text)\n",
        "permitted_tenant_ids_by_permission(p_permission text, p_conditioned boolean)\n",
        ...(name === "jwt"
          ? []
          : [
              "permitted_tenant_ids_by_permission_for(p_user uuid, p_permission text)\n",
              "permitted_tenant_ids_by_permission_for(p_user uuid, p_permission text, p_conditioned boolean)\n",
            ]),
      ];
      for (const head of heads) {
        const fn = fnOf(text, head);
        expect(fn, `${name} ${head}`).not.toContain("permdock_role_grant_keys");
        expect(fn, `${name} ${head}`).not.toContain(
          "jsonb_array_elements_text(coalesce(",
        );
        expect(fn.indexOf("pdk_a(grant_key) as materialized (")).toBeLessThan(
          fn.indexOf("pdk_i(id, grant_key) as materialized ("),
        );
        expect(fn.indexOf("pdk_f(keys) as (")).toBeLessThan(
          fn.indexOf("pdk_i(id, grant_key) as materialized ("),
        );
        expect(fn).toContain(
          ctx.seeds === "view"
            ? `from pg_catalog.unnest(${wanted}) rpk(grant_key) where jsonb_exists(`
            : `and rpk.grant_key = any(${wanted})) rp(grant_key)`,
        );
        expect(fn).toContain(
          "select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)\n  except\n  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d)",
        );
        if (name === "custom" || name === "view") {
          expect(fn).toContain(
            `cross join lateral unnest(pdk_e.keys) k(grant_key)\n      where k.grant_key = any(${wanted})`,
          );
        }
      }
      expect(
        fnOf(
          text,
          "permitted_tenant_permission_keys(p_id text, p_keys text[])",
        ),
      ).not.toContain("pdk_f");
    }
  });

  it("refuses a helper name Postgres would truncate", () => {
    const long = "s".repeat(40);
    expect(() =>
      sql({ ...base, scopes: [{ name: long, key: "orgId" }] }),
    ).toThrow(/longer than 63 bytes/u);
  });

  it("compacts unnumbered single-branch permission_keys with unnest and indexes custom roles with union all", () => {
    const compactPerms = definePermissions({
      invoice: resource({
        id: "id",
        actions: ["list", "export", "read"],
        relations: { org: { field: "orgId", memberOf: "tenant" } },
      }),
    });
    const compactPolicy = definePolicy(compactPerms, {
      roles: [
        role(
          "reader",
          [
            allow([
              compactPerms.invoice.list,
              compactPerms.invoice.export,
              compactPerms.invoice.read,
            ]),
          ],
          { on: "tenant" },
        ),
      ],
      scopes: { tenant: { key: "orgId" } },
      // SAFETY: SQL generation never calls the subject mapper; only the grants are read.
      subject: () => null as never,
    });
    const compactCtx: RlsSqlContext = {
      ...base,
      authorize: "database",
      memberships: {
        scopes: {
          tenant: {
            table: "org_members",
            user: "user_id",
            role: "role",
            columns: { tenant: "org_id" },
          },
        },
      },
      customRoles: { declared: ["reader"], assignable: ["reader"] },
    };
    const compiled = compileGrants(
      compactPolicy,
      compactCtx,
      undefined,
      [],
      false,
    );
    const out = permissionHelpersSql(
      compactCtx,
      shimGrants(compiled.rolePermissions, compiled.conditionedKeys, {}),
      {},
      true,
    );
    expect(out).toContain("pg_catalog.unnest(array[");
    expect(out).toContain("union all");
    expect(out).toContain("order by pdk_c.pri, pdk_c.scope_id nulls last");
  });
});
