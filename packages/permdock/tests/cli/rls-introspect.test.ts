import { describe, expect, it } from "vitest";

import type { ActualRls } from "../../src/cli/rls/introspect.ts";

import { run } from "../../src/cli/core/run.ts";
import {
  diffMixed as diffMixedFindings,
  diffRls as diffRlsFindings,
  expectedRls,
  introspectMixed,
  introspectRls,
  missingIndexes as missingIndexFindings,
  normalizeTableName,
} from "../../src/cli/rls/introspect.ts";
import { fakeSql } from "../fakes/sql.ts";

const messages = (items: readonly { readonly message: string }[]) =>
  items.map((item) => item.message);
const diffRls = (...args: Parameters<typeof diffRlsFindings>) =>
  messages(diffRlsFindings(...args));
const missingIndexes = (...args: Parameters<typeof missingIndexFindings>) =>
  messages(missingIndexFindings(...args));
const diffMixed = (...args: Parameters<typeof diffMixedFindings>) => {
  const result = diffMixedFindings(...args);
  return { drift: messages(result.drift), info: messages(result.info) };
};

const SQL = `create or replace function "app".permdock_has(p_grant text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$ select true $$;
create or replace function "app".guard()
returns trigger
language plpgsql
as $$ begin return new; end $$;`;

const expected = expectedRls(
  [
    {
      name: "post_select",
      table: "post",
      command: "select",
      effect: "allow",
      roles: ["authenticated"],
      using: "true",
    },
    {
      name: "deny_post_delete",
      table: "post",
      command: "delete",
      effect: "deny",
      roles: ["authenticated"],
      using: "false",
    },
  ],
  SQL,
);

const clean: ActualRls = {
  policies: [
    {
      table: "public.post",
      name: "post_select",
      command: "select",
      permissive: true,
      roles: ["authenticated"],
    },
    {
      table: "public.post",
      name: "deny_post_delete",
      command: "delete",
      permissive: false,
      roles: ["authenticated"],
    },
  ],
  leadingColumns: {},
  rlsEnabled: { "public.post": true },
  grants: { "public.post": { authenticated: ["select"] } },
  helpers: {
    "app.permdock_has(text)": { securityDefiner: true, emptySearchPath: true },
  },
};

describe("rls verify --introspect", () => {
  it("expects the security definer helpers, table grants and policies generate writes", () => {
    expect(normalizeTableName('"app"."post"')).toBe("app.post");
    expect(expected.helpers).toStrictEqual(["app.permdock_has(text)"]);
    expect(expected.tables).toStrictEqual(["public.post"]);
    expect(expected.grants).toStrictEqual({
      "public.post": { anon: [], authenticated: ["select"] },
    });
    expect(diffRls(expected, clean)).toStrictEqual([]);
  });

  it("names each difference", () => {
    expect(
      diffRls(expected, {
        ...clean,
        policies: [
          {
            table: "public.post",
            name: "deny_post_delete",
            command: "all",
            permissive: true,
            roles: ["anon", "authenticated"],
          },
        ],
        grants: { "public.post": {} },
        helpers: {},
      }),
    ).toStrictEqual([
      "public.post: policy post_select is missing",
      "public.post: policy deny_post_delete is for all, expected delete",
      "public.post: policy deny_post_delete is permissive, expected restrictive",
      "public.post: policy deny_post_delete applies to anon, authenticated, expected authenticated",
      "public.post: authenticated lacks select, so the policy answers 42501 instead of filtering",
      "app.permdock_has(text): helper is missing",
    ]);
    expect(diffRls(expected, { ...clean, rlsEnabled: {} })).toStrictEqual([
      "public.post: table is missing",
    ]);
    expect(
      diffRls(
        expected,
        { ...clean, grants: { "public.post": {} } },
        { columnGrants: true },
      ),
    ).toStrictEqual([]);
  });

  it("warns about each index target no index starts with", () => {
    const indexed = expectedRls([], SQL, [
      { table: "post", columns: ["author_id"] },
      { table: "app.memberships", columns: ["user_id", "org_id"] },
    ]);
    expect(
      missingIndexes(indexed, {
        ...clean,
        leadingColumns: {
          "public.post": ["id", "author_id"],
          "app.memberships": ["org_id"],
        },
      }),
    ).toStrictEqual([
      "app.memberships: no index starts with user_id, which the policies or helpers filter on; add it, or write it with rls generate --split ...,indexes",
    ]);
  });

  it("does not check a target on a column the table lacks", () => {
    const indexed = expectedRls([], SQL, [
      { table: "post", columns: ["author_id"] },
      { table: "post", columns: ["org_id"] },
    ]);
    expect(
      missingIndexes(indexed, {
        ...clean,
        leadingColumns: { "public.post": ["id"] },
        columns: { "public.post": ["id", "author_id"] },
      }),
    ).toStrictEqual([
      "public.post: no index starts with author_id, which the policies or helpers filter on; add it, or write it with rls generate --split ...,indexes",
    ]);
  });

  it("checks each overload of a helper by its own signature", () => {
    const overloads = expectedRls(
      [],
      `create or replace function "app".permdock_permission_keys()
returns setof text
language sql
stable
as $$ select '' $$;
create or replace function "app".permdock_permission_keys(p_scope text)
returns setof text
language sql
stable
security definer
set search_path = ''
as $$ select '' $$;
create or replace function "app".by_id(p_role_id "public"."roles"."id"%type, p_keys text[] default '{}', p_row "public"."job")
returns void
language plpgsql
security definer
set search_path = ''
as $$ begin end $$;
create or replace function "app".typed(p_at timestamptz, p_n int4, p_name varchar(40), in p_flag bool, out p_ok boolean)
returns boolean
language sql
security definer
set search_path = ''
as $$ select true $$;`,
    );
    expect(overloads.helpers).toStrictEqual([
      "app.permdock_permission_keys(text)",
      "app.by_id(*, text[], job)",
      "app.typed(timestamp with time zone, integer, character varying, boolean)",
    ]);
    const safe = { securityDefiner: true, emptySearchPath: true };
    const invoker = { securityDefiner: false, emptySearchPath: false };
    const actual = (helpers: ActualRls["helpers"]): ActualRls => ({
      ...clean,
      policies: [],
      rlsEnabled: {},
      helpers,
    });
    for (const helpers of [
      {
        "app.permdock_permission_keys()": invoker,
        "app.permdock_permission_keys(text)": safe,
      },
      {
        "app.permdock_permission_keys(text)": safe,
        "app.permdock_permission_keys()": invoker,
      },
    ]) {
      expect(
        diffRls(overloads, {
          ...actual(helpers),
          helpers: {
            ...helpers,
            "app.by_id(uuid, text[], job)": safe,
            "app.typed(timestamp with time zone, integer, character varying, boolean)":
              safe,
          },
        }),
      ).toStrictEqual([]);
    }
    expect(
      diffRls(
        overloads,
        actual({
          "app.permdock_permission_keys(text)": invoker,
          "app.permdock_permission_keys()": safe,
          "app.by_id(uuid, text)": safe,
        }),
      ),
    ).toStrictEqual([
      "app.permdock_permission_keys(text): helper is not security definer",
      "app.permdock_permission_keys(text): helper does not set search_path = ''",
      "app.by_id(*, text[], job): helper is missing",
      "app.typed(timestamp with time zone, integer, character varying, boolean): helper is missing",
    ]);
  });

  it("needs a database: --db-url-stdin, DATABASE_URL or SUPABASE_DB_URL", async () => {
    const result = await run(["rls", "verify", "--introspect"]);
    expect(result.code).toBe(2);
    expect(result.stderr + result.stdout).toContain(
      "rls verify --introspect needs a database: --db-url-stdin, DATABASE_URL or SUPABASE_DB_URL",
    );
  });
});

describe("diffRls details", () => {
  it("leaves the policies an @bsb access tag renders out of policy-extra", () => {
    const tagged = {
      ...expectedRls([], SQL),
      tables: ["public.post"],
      tagged: [{ table: "public.post", name: "bsb_access_post_read" }],
    };
    const found = diffRls(tagged, {
      policies: [
        {
          table: "public.post",
          name: "bsb_access_post_read",
          command: "select",
          permissive: true,
          roles: ["authenticated"],
        },
        {
          table: "public.post",
          name: "bsb_access_post_delete",
          command: "delete",
          permissive: true,
          roles: ["authenticated"],
        },
      ],
      leadingColumns: {},
      rlsEnabled: { "public.post": true },
      grants: {},
      helpers: {},
    });
    expect(found).toContain(
      "public.post: policy bsb_access_post_delete is not generated (permissive delete); a permissive one widens access",
    );
    expect(found.join("\n")).not.toContain("bsb_access_post_read");
  });

  it("names restrictive, extra, disabled, over-granted and unsafe helpers", () => {
    const permissive = expectedRls(
      [
        {
          name: "post_select",
          table: "post",
          command: "select",
          effect: "allow",
          roles: ["anon"],
          using: "true",
        },
      ],
      SQL,
    );
    expect(
      diffRls(permissive, {
        policies: [
          {
            table: "public.post",
            name: "post_select",
            command: "select",
            permissive: false,
            roles: ["anon"],
          },
          {
            table: "public.post",
            name: "hand_written",
            command: "all",
            permissive: true,
            roles: ["authenticated"],
          },
          {
            table: "public.post",
            name: "hand_guard",
            command: "delete",
            permissive: false,
            roles: ["authenticated"],
          },
          {
            table: "public.other",
            name: "elsewhere",
            command: "all",
            permissive: true,
            roles: ["anon"],
          },
        ],
        leadingColumns: {},
        rlsEnabled: { "public.post": true },
        grants: { "public.post": { anon: ["select", "delete"] } },
        helpers: {
          "app.permdock_has(text)": {
            securityDefiner: false,
            emptySearchPath: false,
          },
        },
      }),
    ).toStrictEqual([
      "public.post: policy post_select is restrictive, expected permissive",
      "public.post: policy hand_written is not generated (permissive all); a permissive one widens access",
      "public.post: policy hand_guard is not generated (restrictive delete); a permissive one widens access",
      "public.post: anon holds delete, which no generated policy allows",
      "app.permdock_has(text): helper is not security definer",
      "app.permdock_has(text): helper does not set search_path = ''",
    ]);
    expect(
      diffRls(permissive, {
        policies: [],
        leadingColumns: {},
        rlsEnabled: { "public.post": false },
        grants: {},
        helpers: {},
      }),
    ).toStrictEqual([
      "public.post: policy post_select is missing",
      "public.post: row level security is disabled",
      "app.permdock_has(text): helper is missing",
    ]);
    expect(
      diffRls(
        { ...permissive, grants: {} },
        {
          ...clean,
          policies: [],
          leadingColumns: {},
          rlsEnabled: { "public.post": true },
          grants: {},
        },
      ),
    ).toStrictEqual(["public.post: policy post_select is missing"]);
  });
});

describe("introspectRls and introspectMixed through an injected client", () => {
  it("reads Neon roles, the all command and both search_path spellings", async () => {
    const sql = fakeSql((call) => {
      if (call.sql.includes("roles::text[] as roles")) {
        return {
          rows: [
            {
              target: "public.post",
              policyname: "post_all",
              cmd: "*",
              permissive: "permissive",
              roles: ["anonymous", "authenticated"],
            },
            {
              target: "public.post",
              policyname: "odd",
              cmd: null,
              permissive: "RESTRICTIVE",
              roles: "{x}",
            },
          ],
        };
      }
      if (call.sql.includes("as enabled")) {
        return {
          rows: [
            { target: "public.post", enabled: true },
            { target: "public.off", enabled: "yes" },
          ],
        };
      }
      if (call.sql.includes("role_table_grants")) {
        return {
          rows: [
            {
              target: "public.post",
              grantee: "anonymous",
              privilege: "select",
            },
            {
              target: "public.post",
              grantee: "anonymous",
              privilege: "update",
            },
          ],
        };
      }
      if (call.sql.includes("p.prosecdef")) {
        return {
          rows: [
            { target: "app.a()", definer: true, config: "search_path=''" },
            {
              target: "app.b(text, character varying[])",
              definer: "true",
              config: "search_path=public,work_mem=1",
            },
          ],
        };
      }
      return undefined;
    });
    expect(
      await introspectRls("postgres://fake", expected, sql.connect),
    ).toStrictEqual({
      policies: [
        {
          table: "public.post",
          name: "post_all",
          command: "all",
          permissive: true,
          roles: ["anon", "authenticated"],
        },
        {
          table: "public.post",
          name: "odd",
          command: "",
          permissive: false,
          roles: [],
        },
      ],
      leadingColumns: {},
      columns: {},
      rlsEnabled: { "public.post": true, "public.off": false },
      grants: { "public.post": { anon: ["select", "update"] } },
      helpers: {
        "app.a()": { securityDefiner: true, emptySearchPath: true },
        "app.b(text, character varying[])": {
          securityDefiner: false,
          emptySearchPath: false,
        },
      },
    });
    expect(sql.calls[0]?.values).toStrictEqual([["public.post"]]);
    expect(sql.ended()).toBe(true);
  });

  it("reads seeds, scopes policies to application schemas and sorts RLS tables", async () => {
    const sql = fakeSql((call) => {
      if (call.sql.includes(".role_permissions")) {
        return {
          rows: [
            {
              role: "a",
              permission: "p",
              grant_key: "p",
              scope: "global",
              effect: "deny",
            },
            {
              role: "b",
              permission: "p",
              grant_key: "p#2",
              scope: "org",
              effect: "allow",
            },
          ],
        };
      }
      if (call.sql.includes("as expression")) {
        return {
          rows: [
            {
              target: "public.post",
              policyname: "p",
              expression: "true",
              command: "update",
              restrictive: false,
              roles: "authenticated,anon",
            },
            {
              target: "storage.objects",
              policyname: "s",
              expression: "true",
              command: "all",
              restrictive: true,
              roles: null,
            },
            { target: "auth.users", policyname: "u", expression: "true" },
            { target: "pg_temp_1.t", policyname: "t", expression: "true" },
          ],
        };
      }
      if (call.sql.includes("c.relrowsecurity")) {
        return {
          rows: [
            { target: "public.zeta" },
            { target: "app.alpha" },
            { target: "realtime.x" },
          ],
        };
      }
      return undefined;
    });
    expect(
      await introspectMixed("postgres://fake", 'my"schema', sql.connect),
    ).toStrictEqual({
      seeds: [
        {
          role: "a",
          permission: "p",
          grantKey: "p",
          scope: "global",
          effect: "deny",
        },
        {
          role: "b",
          permission: "p",
          grantKey: "p#2",
          scope: "org",
          effect: "allow",
        },
      ],
      policies: [
        {
          table: "public.post",
          name: "p",
          expression: "true",
          command: "update",
          restrictive: false,
          roles: ["authenticated", "anon"],
        },
        {
          table: "storage.objects",
          name: "s",
          expression: "true",
          command: "all",
          restrictive: true,
          roles: [],
        },
      ],
      rlsTables: ["app.alpha", "public.zeta"],
    });
    expect(sql.statements()[0]).toContain('from "my""schema".role_permissions');
    expect(sql.ended()).toBe(true);
  });

  it("closes the client when a catalog query fails", async () => {
    const sql = fakeSql(() => ({ code: "42501" }));
    await expect(
      introspectMixed("postgres://fake", "public", sql.connect),
    ).rejects.toThrow("SQLSTATE 42501");
    expect(sql.ended()).toBe(true);
  });
});

describe("diffMixed", () => {
  const seed = {
    role: "admin",
    permission: "asset.update",
    grantKey: "asset.update",
    scope: "organization",
    effect: "allow",
  } as const;
  const mixed = {
    schema: "public",
    seeds: [seed],
    permissions: ["asset.update", "quote.read"],
    rowConditions: ["quote.read"],
  };

  it("diffs seeds exactly and checks every hand-written policy key", () => {
    const result = diffMixed(mixed, {
      seeds: [
        { ...seed, grantKey: "asset.delete", permission: "asset.delete" },
      ],
      policies: [
        {
          table: "public.asset",
          name: "assets_update",
          expression:
            "(organization_id IN ( SELECT public.permitted_organization_ids('asset.update'::text)))",
        },
        {
          table: "public.quote",
          name: "quotes_select",
          expression:
            "(organization_id IN ( SELECT public.permitted_organization_ids('quote.read'::text)))",
        },
        {
          table: "public.note",
          name: "notes_select",
          expression: "public.permdock_has('note.read'::text)",
        },
      ],
      rlsTables: [
        "public.asset",
        "public.legacy",
        "public.note",
        "public.quote",
      ],
    });
    expect(result.drift).toStrictEqual([
      "public.role_permissions: missing admin allow asset.update on organization",
      "public.role_permissions: unexpected admin allow asset.delete on organization",
      "public.quote: policy quotes_select passes quote.read, whose grants carry row conditions the helpers do not check: the policy grants more than the application does",
      "public.note: policy notes_select passes note.read, which the policy does not declare, so it always denies",
    ]);
    expect(result.info).toStrictEqual([
      "public.legacy: no policy calls a PermDock helper",
    ]);
  });

  it("accepts a helper call that ands the where equalities and rejects one that ors them", () => {
    const expression =
      "((organization_id = ANY (ARRAY (SELECT public.permitted_organization_ids('quote.read'::text)))) AND (status = 'sent'::text))";
    const covered = {
      ...mixed,
      seeds: [seed],
      coverage: {
        "quote.read": { equalities: ["status = 'sent'"], relations: [] },
      },
    };
    const policy = { table: "public.quote", name: "quotes_select", expression };
    expect(
      diffMixed(covered, {
        seeds: [seed],
        policies: [policy],
        rlsTables: ["public.quote"],
      }).drift,
    ).toStrictEqual([]);
    expect(
      diffMixed(covered, {
        seeds: [seed],
        policies: [
          {
            ...policy,
            expression:
              "(organization_id = ANY (ARRAY (SELECT public.permitted_organization_ids('quote.read'::text)))) OR (status = 'sent'::text)",
          },
        ],
        rlsTables: ["public.quote"],
      }).drift,
    ).toStrictEqual([
      "public.quote: policy quotes_select passes quote.read, whose grants carry row conditions the helpers do not check: the policy grants more than the application does",
    ]);
  });

  it("accepts an assurance grantee when the policy ands permdock_assurance_met", () => {
    const coverage = {
      ...mixed,
      seeds: [seed],
      coverage: {
        "quote.read": {
          equalities: ["status = 'sent'"],
          relations: [],
          assurance: true as const,
        },
      },
    };
    const listed = (expression: string) =>
      diffMixed(coverage, {
        seeds: [seed],
        policies: [
          { table: "public.quote", name: "quotes_select", expression },
        ],
        rlsTables: ["public.quote"],
      }).drift;
    // How Postgres deparses the policy `rls generate` writes for supabaseMfa().
    expect(
      listed(
        "(((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('quote.read'::text) AS permitted_organization_ids))) AND ( SELECT permdock.permdock_assurance_met(ARRAY['aal2'::text], NULL::text[], NULL::integer) AS permdock_assurance_met)) AND (status = 'sent'::text))",
      ),
    ).toStrictEqual([]);
    expect(
      listed(
        "((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('quote.read'::text) AS permitted_organization_ids))) AND (status = 'sent'::text))",
      ),
    ).toStrictEqual([
      "public.quote: policy quotes_select passes quote.read, whose grants carry row conditions the helpers do not check: the policy grants more than the application does",
    ]);
    expect(
      listed(
        "(((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('quote.read'::text) AS permitted_organization_ids))) OR ( SELECT permdock.permdock_assurance_met(ARRAY['aal2'::text], NULL::text[], NULL::integer) AS permdock_assurance_met)) AND (status = 'sent'::text))",
      ),
    ).toHaveLength(1);
  });

  it("accepts a scope relation when the policy calls member_<scope>_ids", () => {
    const coverage = {
      ...mixed,
      seeds: [seed],
      coverage: { "quote.read": { equalities: [], relations: ["customer"] } },
    };
    const listed = (expression: string) =>
      diffMixed(coverage, {
        seeds: [seed],
        policies: [
          { table: "public.quote", name: "quotes_select", expression },
        ],
        rlsTables: ["public.quote"],
      }).drift;
    expect(
      listed(
        "permitted_organization_ids('quote.read') or customer_id = any(array(select member_customer_ids()))",
      ),
    ).toStrictEqual([]);
    expect(listed("permitted_organization_ids('quote.read')")).toStrictEqual([
      "public.quote: policy quotes_select passes quote.read, whose grants carry row conditions the helpers do not check: the policy grants more than the application does",
    ]);
  });

  it("accepts declared <permission>@<level> keys and points a conditioned one to the row helper", () => {
    const level = (key: string, conditioned: boolean) => ({
      key,
      permission: "jobs.create",
      conditioned,
      rowHelper: "can_jobs",
    });
    const result = diffMixed(
      {
        ...mixed,
        seeds: [seed],
        permissions: [...mixed.permissions, "jobs.create"],
        levels: [
          level("jobs.create@own", true),
          level("jobs.create@all", false),
        ],
      },
      {
        seeds: [seed],
        policies: [
          {
            table: "public.jobs",
            name: "jobs_insert",
            expression:
              "((organization_id IN ( SELECT public.permitted_organization_ids('jobs.create@all'::text))) OR (organization_id IN ( SELECT public.permitted_organization_ids('jobs.create@own'::text))))",
          },
          {
            table: "public.jobs",
            name: "jobs_insert_team",
            expression:
              "(organization_id IN ( SELECT public.permitted_organization_ids('jobs.create@team'::text)))",
          },
        ],
        rlsTables: ["public.jobs"],
      },
    );
    expect(result.drift).toStrictEqual([
      "public.jobs: policy jobs_insert_team passes jobs.create@team, which the policy does not declare, so it always denies",
    ]);
    expect(result.info).toStrictEqual([
      "public.jobs: policy jobs_insert passes jobs.create@own, which skips the level's row condition, so holders of it are denied there; use can_jobs(jobs, 'jobs.create')",
    ]);
  });

  it("counts a key-less member helper call as coverage", () => {
    const result = diffMixed(mixed, {
      seeds: [seed],
      policies: [
        {
          table: "public.asset",
          name: "assets_select",
          expression:
            "(organization_id IN ( SELECT public.member_organization_ids()))",
        },
      ],
      rlsTables: ["public.asset"],
    });
    expect(result).toStrictEqual({ drift: [], info: [] });
  });

  it("with rls.readOnlyActors, names each write a client reaches without permdock_actor_may_write", () => {
    const write = (
      table: string,
      name: string,
      command: string,
      expression: string,
      restrictive = false,
      roles: readonly string[] = ["authenticated"],
    ) => ({ table, name, command, expression, restrictive, roles });
    const helper =
      "(organization_id IN ( SELECT public.permitted_organization_ids('asset.update'::text)))";
    const guard =
      "( SELECT public.permdock_actor_may_write() AS permdock_actor_may_write)";
    const policies = [
      write("public.asset", "assets_update", "update", helper),
      write("public.asset", "assets_ro", "all", guard, true),
      write(
        "public.quote",
        "quotes_insert",
        "insert",
        `${helper} AND ${guard}`,
      ),
      write("public.quote", "quotes_delete", "delete", helper),
      write("public.quote", "quotes_select", "select", helper),
      write("public.note", "notes_update", "update", helper, false, [
        "service_role",
      ]),
    ];
    const actual = { seeds: [seed], policies, rlsTables: [] };
    expect(diffMixed(mixed, actual).drift).toStrictEqual([]);
    expect(
      diffMixed({ ...mixed, readOnlyActors: true }, actual).drift,
    ).toStrictEqual([
      "public.quote: delete policies for authenticated do not call permdock_actor_may_write(), so a read-only support or impersonation session can write (rls.readOnlyActors)",
    ]);
  });

  it("with rls.readOnlyActors, accepts the restrictive policy rls generate writes", () => {
    const helper =
      "(organization_id IN ( SELECT public.permitted_organization_ids('asset.update'::text)))";
    const inline =
      "(NOT COALESCE(((( SELECT auth.jwt() AS jwt) -> 'act'::text) ->> 'kind'::text) = 'support'::text, false) OR COALESCE((((( SELECT auth.jwt() AS jwt) -> 'act'::text) ->> 'read_only'::text) = 'false'::text), false))";
    const policies = [
      {
        table: "public.asset",
        name: "assets_update",
        command: "update",
        expression: helper,
        restrictive: false,
        roles: ["authenticated"],
      },
      {
        table: "public.asset",
        name: "asset_update_read_only_actors",
        command: "update",
        expression: inline,
        restrictive: true,
        roles: ["authenticated"],
      },
    ];
    const actual = { seeds: [seed], policies, rlsTables: [] };
    expect(
      diffMixed({ ...mixed, readOnlyActors: true }, actual).drift,
    ).toStrictEqual([]);
  });
});
