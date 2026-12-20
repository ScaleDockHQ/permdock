import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { Condition } from "../../src/index.ts";

import {
  activeInstancesSql,
  activeRowSql,
  checkSuspension,
} from "../../src/cli/sql/active.ts";
import {
  arrayColumnsOf,
  columnTypesOf,
  firstScopeType,
  scopeTypeOf,
  tenantTypeOf,
} from "../../src/cli/sql/columns.ts";
import {
  andConditions,
  claimPath,
  compileConditionSql,
  contextRefs,
  sqlFunctionNames,
} from "../../src/cli/sql/conditions.ts";
import { parseMembershipsFlag } from "../../src/cli/sql/context.ts";
import {
  graphHelper,
  graphSqlName,
  graphSqlText,
  linkHelper,
  memberIdsHelper,
  permittedIdsHelper,
  scopeTable,
} from "../../src/cli/sql/names.ts";
import { declaredArray, textArrayLiteral } from "../../src/cli/sql/quote.ts";
import {
  subjectClaimJsonSql,
  subjectClaimSql,
} from "../../src/cli/sql/subject.ts";
import { qualifySqlTable } from "../../src/core/sql.ts";

describe(declaredArray, () => {
  it("writes an empty array and a quoted list", () => {
    expect(declaredArray([])).toBe("'{}'::text[]");
    expect(declaredArray(["admin", "member"])).toBe(
      "array['admin', 'member']::text[]",
    );
  });
});
import { definePermissions, definePolicy, resource } from "../../src/index.ts";

const scopes = [
  { name: "org", key: "org_id" },
  { name: "team", key: "team_id", within: "org" },
  { name: "project", key: "project_id", within: "team" },
];

function ctx(extra: Partial<RlsSqlContext> = {}): RlsSqlContext {
  return {
    dialect: "supabase",
    scopes,
    tenantClaim: "tenant_id",
    gucPrefix: "app",
    ...extra,
  };
}

const sql = (condition: Condition, extra: Partial<RlsSqlContext> = {}) =>
  compileConditionSql(condition, ctx(extra));

describe("suspension rows", () => {
  it("checks an active row by disabledAt and by status", () => {
    expect(
      activeRowSql(
        { table: "app.users", id: "id", disabledAt: "banned_at" },
        "x",
      ),
    ).toBe(
      'coalesce(x in (select s."id" from "app"."users" s where s."banned_at" is null), false)',
    );
    expect(
      activeRowSql({ table: "users", id: "id", status: "state" }, "x"),
    ).toBe(
      'coalesce(x in (select s."id" from "public"."users" s where s."state"::text = any(array[]::text[])), false)',
    );
  });

  it.each([
    [
      { users: { table: "users", id: "id" } },
      "rls.suspension.users needs disabledAt or status",
    ],
    [
      { users: { table: "users", id: "id", status: "s" } },
      "rls.suspension.users.status needs the active values",
    ],
    [
      { users: { table: "users", id: "id", status: "s", active: [] } },
      "needs the active values",
    ],
    [
      { scopes: { nope: { table: "t", id: "id", disabledAt: "d" } } },
      "rls.suspension.scopes.nope names a scope",
    ],
  ])("refuses %j", (suspension, message) => {
    expect(() => checkSuspension(suspension, scopes)).toThrow(message);
  });

  it("keys scopes by declared name and drops an empty scope map", () => {
    expect(
      checkSuspension(
        { scopes: { tenant: { table: "orgs", id: "id", disabledAt: "d" } } },
        scopes,
      ),
    ).toStrictEqual({
      scopes: { org: { table: "orgs", id: "id", disabledAt: "d" } },
    });
    expect(checkSuspension({ scopes: {} }, scopes)).toStrictEqual({});
    expect(checkSuspension(undefined, scopes)).toBeUndefined();
  });

  it("needs the ancestor id on a suspendable chain", () => {
    const suspended = ctx({
      suspension: {
        scopes: { org: { table: "orgs", id: "id", disabledAt: "d" } },
      },
    });
    expect(
      activeInstancesSql(suspended, "team", (name) =>
        name === "org" ? "m.org_id" : "m.team_id",
      ),
    ).toStrictEqual([
      'coalesce((m.org_id)::uuid in (select s."id" from "public"."orgs" s where s."d" is null), false)',
    ]);
    expect(() =>
      activeInstancesSql(suspended, "team", () => undefined),
    ).toThrow("rls.suspension.scopes.org needs the org id on team memberships");
  });
});

describe("suspension keep", () => {
  const keeping = ctx({
    suspension: {
      scopes: {
        org: {
          table: "orgs",
          id: "id",
          disabledAt: "d",
          keep: ["org.restore", { key: "org.export" }],
        },
        team: { table: "teams", id: "id", disabledAt: "d" },
      },
    },
  });
  const idOf = (name: string) => (name === "org" ? "m.org_id" : "m.team_id");
  const org =
    'coalesce((m.org_id)::uuid in (select s."id" from "public"."orgs" s where s."d" is null), false)';
  const team =
    'coalesce((m.team_id)::uuid in (select s."id" from "public"."teams" s where s."d" is null), false)';

  it("normalises references to sorted keys", () => {
    expect(
      checkSuspension(keeping.suspension, scopes)?.scopes?.["org"],
    ).toStrictEqual({
      table: "orgs",
      id: "id",
      disabledAt: "d",
      keep: ["org.export", "org.restore"],
    });
    expect(() =>
      checkSuspension(
        {
          scopes: {
            org: { table: "orgs", id: "id", disabledAt: "d", keep: [""] },
          },
        },
        scopes,
      ),
    ).toThrow("a list of permissions or permission keys");
  });

  it("drops the check of a scope that keeps a key known now", () => {
    expect(
      activeInstancesSql(keeping, "team", idOf, { key: "org.restore" }),
    ).toStrictEqual([team]);
    expect(
      activeInstancesSql(keeping, "team", idOf, { key: "team.read" }),
    ).toStrictEqual([team, org]);
    expect(
      activeInstancesSql({ ...keeping, permission: "org.export" }, "org", idOf),
    ).toStrictEqual([]);
    expect(activeInstancesSql(keeping, "org", idOf)).toStrictEqual([org]);
  });

  it("compares a permission read at run time with the kept keys", () => {
    expect(
      activeInstancesSql(keeping, "team", idOf, { sql: "p.key" }),
    ).toStrictEqual([
      team,
      `(${org} or p.key = any(array['org.export', 'org.restore']::text[]))`,
    ]);
  });
});

describe("types and names", () => {
  it("reads scope types by declaration, then position", () => {
    const typed = ctx({
      tenantType: "text",
      scopeTypes: { team: "bigint", project: "int" },
    });
    expect([
      scopeTypeOf(typed, "org"),
      scopeTypeOf(typed, "team"),
      scopeTypeOf(typed, "project"),
    ]).toStrictEqual(["text", "bigint", "int"]);
    expect(scopeTypeOf(ctx({ tenantType: "text" }), "team")).toBe("text");
    expect(() =>
      tenantTypeOf(ctx({ tenantType: "uuid; drop table x" })),
    ).toThrow("unsafe SQL type 'uuid; drop table x'");
  });

  it("refuses unsafe helper, link and claim names", () => {
    expect(() => permittedIdsHelper("Org")).toThrow("unsafe scope name 'Org'");
    expect(() => memberIdsHelper("org-x")).toThrow("unsafe scope name 'org-x'");
    expect(() => linkHelper("doc", "folder-x")).toThrow(
      "link 'folder-x' on doc is not a SQL name",
    );
    expect(() => graphHelper("chat-thread")).toThrow(
      "resource 'chat-thread' is not a SQL name",
    );
    expect(linkHelper("doc", "folder")).toBe("permdock_link_doc_folder");
    expect(linkHelper("chatMessage", "parentThread")).toBe(
      "permdock_link_chat_message_parent_thread",
    );
    expect(graphHelper("chatThread")).toBe("permitted_chat_thread_ids");
    expect(graphSqlName("HTMLPage")).toBe("html_page");
    expect(graphSqlName("knowledge_collection")).toBe("knowledge_collection");
    expect(() => subjectClaimSql(ctx(), "a-b")).toThrow(
      "unsafe claim name 'a-b'",
    );
    expect(() => subjectClaimJsonSql(ctx(), "a b")).toThrow(
      "unsafe claim name 'a b'",
    );
  });

  it.each([
    ["supabase", `((select auth.jwt()) -> 'org')`],
    ["neon", `((select auth.session()) -> 'org')`],
    ["guc", `nullif((select current_setting('app.org', true)), '')::jsonb`],
  ] as const)("reads a %s claim as jsonb", (dialect, expected) => {
    expect(subjectClaimJsonSql(ctx({ dialect }), "org")).toBe(expected);
  });

  it("qualifies tables and renders graph parts", () => {
    expect(qualifySqlTable("docs")).toBe("public.docs");
    expect(qualifySqlTable("app.docs")).toBe("app.docs");
    expect(
      graphSqlText(
        [
          { text: "x = " },
          { value: 3 },
          { text: " and " },
          { column: "id" },
          { text: " = " },
          { subject: true },
          { value: "it's" },
        ],
        ctx({ dialect: "neon" }),
      ),
    ).toBe(`x = 3 and "id" = (select auth.user_id())'it''s'`);
  });

  it("bounds claim paths", () => {
    expect(claimPath("principal.claims.a.b")).toStrictEqual(["a", "b"]);
    expect(claimPath("principal.id")).toBeUndefined();
    expect(() =>
      claimPath(
        `principal.claim.${Array.from({ length: 9 }, () => "a").join(".")}`,
      ),
    ).toThrow("is deeper than 8");
    expect(() => claimPath("principal.claim.__proto__")).toThrow(
      "unsafe claim name '__proto__'",
    );
  });
});

describe("column types from JSON Schema", () => {
  it("maps numbers, booleans, formats and nullable variants", () => {
    expect(
      columnTypesOf({
        properties: {
          n: { type: "integer" },
          f: { type: ["number", "null"] },
          b: { type: "boolean" },
          at: { type: "string", format: "date-time" },
          day: { type: "string", format: "date" },
          id: { type: "string", format: "uuid" },
          s: { type: "string" },
          any: { anyOf: [{ type: "integer" }, { type: "null" }] },
          one: { oneOf: [{ type: "boolean" }] },
          two: { anyOf: [{ type: "integer" }, { type: "string" }] },
          many: { type: ["integer", "string"] },
          obj: { type: "object" },
          junk: 3,
          __proto__: { type: "integer" },
        },
      }),
    ).toStrictEqual({
      n: "numeric",
      f: "numeric",
      b: "boolean",
      at: "timestamptz",
      day: "date",
      id: "uuid",
      any: "numeric",
      one: "boolean",
    });
    expect(
      columnTypesOf({
        properties: JSON.parse('{"__proto__": { "type": "integer" }}'),
      }),
    ).toStrictEqual({});
    expect(firstScopeType({ tenant: "text" }, [])).toBe("text");
    expect(firstScopeType(undefined, [])).toBe("uuid");
    expect(columnTypesOf(null)).toStrictEqual({});
    expect(columnTypesOf({ properties: [] })).toStrictEqual({});
  });

  it("maps array columns to their item type", () => {
    expect(
      arrayColumnsOf({
        properties: {
          tags: { type: "array", items: { type: "string" } },
          ids: {
            type: ["array", "null"],
            items: { type: "string", format: "uuid" },
          },
          n: { type: "integer" },
          junk: "x",
        },
      }),
    ).toStrictEqual({ tags: "text", ids: "uuid" });
    expect(arrayColumnsOf(undefined)).toStrictEqual({});
  });
});

describe("compileConditionSql values and refs", () => {
  it.each([
    [
      { op: "eq", field: "at", value: { date: "2026-01-01" } },
      `"at" = '2026-01-01T00:00:00.000Z'`,
    ],
    [{ op: "eq", field: "n", value: Number.POSITIVE_INFINITY }, `"n" = null`],
    [{ op: "ne", field: "b", value: false }, `"b" <> false`],
    [{ op: "gt", field: "n", value: null }, `"n" > null`],
    [
      { op: "eq", field: "org", value: { ref: "principal.tenant" } },
      `"org" = ((select auth.jwt()) ->> 'tenant_id')::uuid`,
    ],
    [
      { op: "eq", field: "org", value: { ref: "principal.claim.tenant_id" } },
      `"org" = ((select auth.jwt()) ->> 'tenant_id')::uuid`,
    ],
    [{ op: "lt", field: "at", value: { ref: "now" } }, `"at" < now()`],
    [{ op: "eq", field: "tags", value: ["a", 1] }, `"tags" = array['a', 1]`],
    [{ op: "or", conditions: [] }, "false"],
    [{ op: "isNull", field: "x", value: false }, `"x" is not null`],
    [{ op: "opaque", sql: "raw()", fingerprint: "f" }, "raw()"],
    [{ op: "notIn", field: "s", value: ["a", "b"] }, `"s" not in ('a', 'b')`],
  ] as const)("compiles %j", (condition, expected) => {
    expect(sql(condition)).toBe(expected);
  });

  it("casts claims to typed columns per dialect", () => {
    const columnTypes = {
      n: "numeric",
      b: "boolean",
      at: "timestamptz",
      s: "text",
    };
    expect(
      sql(
        { op: "eq", field: "n", value: { ref: "principal.claim.level" } },
        { columnTypes },
      ),
    ).toBe(
      `"n" = (case when jsonb_typeof(((select auth.jwt()) -> 'level')) = 'number' then ((select auth.jwt()) ->> 'level')::numeric end)`,
    );
    expect(
      sql(
        { op: "eq", field: "b", value: { ref: "principal.claims.app.flag" } },
        { columnTypes, dialect: "neon" },
      ),
    ).toBe(
      `"b" = (case when jsonb_typeof(((select auth.session()) -> 'app' -> 'flag')) = 'boolean' then ((select auth.session()) -> 'app' ->> 'flag')::boolean end)`,
    );
    expect(
      sql(
        { op: "eq", field: "n", value: { ref: "principal.claim.level" } },
        { columnTypes, dialect: "guc" },
      ),
    ).toBe(`"n" = ((select current_setting('app.level', true))::numeric)`);
    expect(
      sql(
        { op: "eq", field: "at", value: { ref: "principal.claims.app.since" } },
        { columnTypes, dialect: "guc" },
      ),
    ).toBe(
      `"at" = ((nullif((select current_setting('app.app', true)), '')::jsonb ->> 'since')::timestamptz)`,
    );
    expect(
      sql(
        { op: "eq", field: "s", value: { ref: "principal.claim.x" } },
        { columnTypes },
      ),
    ).toBe(`"s" = ((select auth.jwt()) ->> 'x')`);
  });

  it("compiles in and notIn against array claims", () => {
    expect(
      sql(
        { op: "in", field: "n", value: { ref: "principal.claim.levels" } },
        { columnTypes: { n: "numeric" } },
      ),
    ).toBe(
      `"n" = any (array(select (e #>> '{}')::numeric from jsonb_array_elements(case when jsonb_typeof(((select auth.jwt()) -> 'levels')) = 'array' then ((select auth.jwt()) -> 'levels') else '[]'::jsonb end) e where jsonb_typeof(e) = 'number'))`,
    );
    expect(
      sql({ op: "notIn", field: "s", value: { ref: "principal.claim.tags" } }),
    ).toContain(
      `("s" is not null and not ("s" = any (array(select (e #>> '{}') from`,
    );
    expect(() =>
      sql({ op: "in", field: "s", value: { ref: "principal.id" } }),
    ).toThrow("non-portable in against 'principal.id'");
    expect(
      sql(
        { op: "in", field: "n", value: { ref: "principal.claim.levels" } },
        { columnTypes: { n: "numeric" }, dialect: "guc" },
      ),
    ).toContain("current_setting('app.levels', true)");
  });

  it("compiles contains on text and on array columns", () => {
    expect(sql({ op: "contains", field: "name", value: "a_b" })).toBe(
      `"name"::text like '%' || replace(replace(replace('a_b'::text, '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%' escape '\\'`,
    );
    expect(
      sql(
        { op: "contains", field: "tags", value: "x" },
        { arrayColumns: { tags: "text" } },
      ),
    ).toBe(`'x' = any("tags")`);
  });

  it.each([
    [{ ref: "context.ip" }, "'context.ip' is request context"],
    [{ ref: "principal.email" }, "non-portable subject ref 'principal.email'"],
  ])("refuses the ref %j", (value, message) => {
    expect(() => sql({ op: "eq", field: "x", value })).toThrow(message);
  });

  it("refuses a value it cannot write", () => {
    // SAFETY: a value no condition schema admits, to reach the fail-closed throw.
    const odd = {
      op: "eq",
      field: "x",
      value: Symbol("x"),
    } as unknown as Condition;
    expect(() => sql(odd)).toThrow("non-portable condition value");
  });

  it("writes a sqlFunction call or its inline twin", () => {
    const call: Condition = {
      op: "sqlFunction",
      name: "app.job_ok",
      args: [{ field: "id" }, { ref: "principal.id" }, "x"],
      twin: { op: "eq", field: "owner", value: { ref: "principal.id" } },
    };
    expect(sql(call)).toBe(
      `"app"."job_ok"("id", (select "permdock".permdock_user_id()), 'x')`,
    );
    expect(sql(call, { inlineFunctions: true })).toBe(
      `"owner" = (select "permdock".permdock_user_id())`,
    );
  });

  it("writes a sqlFunction set as an array of its rows without row fields", () => {
    const call: Condition = {
      op: "sqlFunction",
      name: "app.job_ok",
      args: [{ field: "id" }, { ref: "principal.id" }, "x"],
      set: { column: "id" },
      twin: { op: "eq", field: "owner", value: { ref: "principal.id" } },
    };
    expect(sql(call)).toBe(
      `"id" = any(array(select "app"."job_ok"((select "permdock".permdock_user_id()), 'x')))`,
    );
    expect(sql(call, { inlineFunctions: true })).toBe(
      `"owner" = (select "permdock".permdock_user_id())`,
    );
    const noArgs: Condition = {
      op: "sqlFunction",
      name: "file_ids_for",
      args: [],
      set: { column: "id" },
      twin: { op: "eq", field: "owner", value: { ref: "principal.id" } },
    };
    expect(sql(noArgs)).toBe(`"id" = any(array(select "file_ids_for"()))`);
  });
});

describe("compileConditionSql memberOf", () => {
  const memberships = {
    scopes: {
      team: {
        table: "team_members",
        user: "user_id",
        role: "role",
        via: "via",
        expiresAt: "expires_at",
        columns: { team: "team_id", org: "org_id" },
      },
    },
    resource: {
      doc: {
        table: "doc_members",
        user: "user_id",
        role: "role",
        id: "doc_id",
      },
      folder: {
        table: "folder_members",
        user: "user_id",
        role: "role",
        id: "folder_id",
      },
      noid: { table: "x_members", user: "user_id", role: "role" },
    },
  };

  it("scopes a non-root membership to the active tenant and filters kinds", () => {
    const out = sql(
      {
        op: "memberOf",
        scope: "team",
        field: "team_id",
        roles: ["lead", "o'k"],
      },
      {
        memberships,
        ownership: { kinds: { lead: ["staff"] }, assigns: [], counted: [] },
      },
    );
    expect(out).toContain(`m."role" = any('{lead,o''k}')`);
    expect(out).toContain(
      `case m."role"::text when 'lead' then coalesce(m."via"::text, '') = any(array['staff']::text[]) else true end`,
    );
    expect(out).toContain(`(m."expires_at" is null or m."expires_at" > now())`);
    expect(out).toContain(
      `m."org_id" = ((select auth.jwt()) ->> 'tenant_id')::uuid`,
    );
  });

  it("uses the role kind check for a single role", () => {
    const out = sql(
      { op: "memberOf", scope: "team", field: "team_id", roles: ["lead"] },
      {
        memberships,
        ownership: { kinds: { lead: ["staff"] }, assigns: [], counted: [] },
      },
    );
    expect(out).toContain(
      `coalesce(m."via"::text, '') = any(array['staff']::text[])`,
    );
  });

  it("reads a constant via as the kind of every row", () => {
    const out = sql(
      { op: "memberOf", scope: "team", field: "team_id", roles: ["lead"] },
      {
        memberships: {
          scopes: {
            team: { ...memberships.scopes.team, via: { value: "staff" } },
          },
        },
        ownership: { kinds: { lead: ["staff"] }, assigns: [], counted: [] },
      },
    );
    expect(out).not.toContain("coalesce");
    expect(out).not.toContain(`m."via"`);
    const other = sql(
      { op: "memberOf", scope: "team", field: "team_id", roles: ["lead"] },
      {
        memberships: {
          scopes: {
            team: { ...memberships.scopes.team, via: { value: "contact" } },
          },
        },
        ownership: { kinds: { lead: ["staff"] }, assigns: [], counted: [] },
      },
    );
    expect(other).toMatch(/\band false\b/u);
  });

  it("walks resource parents through their own tables", () => {
    const out = sql(
      {
        op: "memberOf",
        scope: "resource",
        resource: "doc",
        field: "id",
        roles: [],
        parents: [
          "parent_id",
          { resource: "folder", field: "folder_id" },
          { resource: "noid", field: "x" },
          { resource: "gone", field: "y" },
        ],
      },
      { memberships },
    );
    expect(out).toBe(
      `("id" = any(array(select m."doc_id" from "doc_members" m where m."user_id" = (select "permdock".permdock_user_id()))) or "parent_id" = any(array(select m."doc_id" from "doc_members" m where m."user_id" = (select "permdock".permdock_user_id()))) or "folder_id" = any(array(select m."folder_id" from "folder_members" m where m."user_id" = (select "permdock".permdock_user_id()))))`,
    );
  });

  it("quotes role names that would split an array literal, and compiles an empty in", () => {
    expect(textArrayLiteral(["admin", "a,b", 'x"y', "null", "o'k"])).toBe(
      `'{admin,"a,b","x\\"y","null",o''k}'`,
    );
    expect(sql({ op: "in", field: "id", value: [] })).toBe("false");
    expect(sql({ op: "notIn", field: "id", value: [] })).toBe(
      `"id" is not null`,
    );
  });

  it.each([
    [
      { op: "memberOf", scope: "region", field: "r", roles: [] },
      "memberOf region names a scope the policy does not declare",
    ],
    [
      {
        op: "memberOf",
        scope: "resource",
        resource: "noid",
        field: "id",
        roles: [],
      },
      "memberships mapping for resource is missing the row column",
    ],
    [
      { op: "memberOf", scope: "resource", field: "id", roles: [] },
      "memberOf resource needs a memberships table mapping",
    ],
    [
      { op: "memberOf", scope: "project", field: "p", roles: [] },
      "memberOf project needs a memberships table mapping",
    ],
  ] as const)("refuses %j", (condition, message) => {
    expect(() => sql(condition, { memberships })).toThrow(message);
  });

  it("admits every tenant of the subject with rls.tenants 'all'", () => {
    expect(
      sql(
        { op: "memberOf", scope: "org", field: "org_id", roles: [] },
        { tenants: "all" },
      ),
    ).toBe(`"org_id" = any(array(select "permdock".member_org_ids()))`);
    const nested = sql(
      { op: "memberOf", scope: "team", field: "team_id", roles: ["lead"] },
      { memberships, tenants: "all" },
    );
    expect(nested).toContain(`m."role" = any('{lead}')`);
    expect(nested).not.toContain("tenant_id");
  });

  it("reads the root scope from the tenant claim with suspension checks", () => {
    expect(
      sql({ op: "memberOf", scope: "org", field: "org_id", roles: [] }),
    ).toBe(`"org_id" = ((select auth.jwt()) ->> 'tenant_id')::uuid`);
    expect(
      sql(
        { op: "memberOf", scope: "org", field: "org_id", roles: [] },
        {
          suspension: {
            users: { table: "users", id: "id", disabledAt: "d" },
            scopes: { org: { table: "orgs", id: "id", disabledAt: "d" } },
          },
        },
      ),
    ).toBe(
      `("org_id" = ((select auth.jwt()) ->> 'tenant_id')::uuid and coalesce((select "permdock".permdock_user_id()) in (select s."id" from "public"."users" s where s."d" is null), false) and coalesce(("org_id")::uuid in (select s."id" from "public"."orgs" s where s."d" is null), false))`,
    );
  });

  it("reads a sourced scope through member_<scope>_ids in database mode", () => {
    const source = { sql: { table: "m", columns: ["user_id"], scope: "team" } };
    expect(
      sql(
        { op: "memberOf", scope: "team", field: "team_id", roles: [] },
        // SAFETY: scopeSources reads only sql.scope of a source.
        { authorize: "database", sources: [source as never], schema: "authz" },
      ),
    ).toBe(`"team_id" = any(array(select "authz".member_team_ids()))`);
  });
});

describe("compileConditionSql related", () => {
  it("reads the helper directly at depth 0 and through the closure with a cap", () => {
    const related = {
      op: "related",
      resource: "folder",
      relation: "viewer",
      field: "folder_id",
      depth: 0,
    } as const;
    expect(sql(related)).toBe(
      `"folder_id"::uuid in (select "permdock".permitted_folder_ids('viewer'))`,
    );
    expect(sql(related, { columnTypes: { folder_id: "uuid" } })).toBe(
      `"folder_id" in (select "permdock".permitted_folder_ids('viewer'))`,
    );
    expect(
      sql(
        { ...related, depth: 3 },
        {
          graph: { closures: { folder: 8 } },
          columnTypes: { folder_id: "text" },
        },
      ),
    ).toBe(
      `"folder_id"::uuid in (select descendant::uuid from "permdock".permdock_closure where resource = 'folder' and depth <= 3 and ancestor = any (array(select (pdk_g.id)::text from "permdock".permitted_folder_ids('viewer') pdk_g(id))))`,
    );
    expect(
      sql(
        { ...related, depth: 8, parent: true, restricted: "restricted" },
        { graph: { closures: { folder: 8 } } },
      ),
    ).toBe(
      `("folder_id"::uuid in (select descendant::uuid from "permdock".permdock_closure where resource = 'folder' and ancestor = any (array(select (pdk_g.id)::text from "permdock".permitted_folder_ids('viewer') pdk_g(id)))) and "restricted" is not true)`,
    );
  });

  it("compiles a link hop from the policy resources", () => {
    const permissions = definePermissions({
      folder: resource({
        actions: ["read"],
        links: { team: { field: "teamId", resource: "team" } },
      }),
      team: resource({ actions: ["read"] }),
    });
    const defined = definePolicy(permissions, { subject: () => null });
    const hop = {
      op: "related",
      resource: "team",
      relation: "",
      field: "team_id",
      depth: 0,
      permission: "team.read",
    } as const;
    const graph = {
      closures: {},
      resources: defined.resources,
      tables: { folder: "public.folders", team: "public.teams" },
    };
    expect(
      sql({ ...hop, hops: [{ resource: "folder", link: "team" }] }, { graph }),
    ).toContain("team_id");
    expect(
      sql(
        {
          ...hop,
          hops: [
            { resource: "folder", link: "team" },
            { resource: "team", link: "folder" },
          ],
        },
        { graph: { closures: {}, resources: defined.resources } },
      ),
    ).toContain("team");
  });

  it("needs the policy resources for link hops", () => {
    expect(() =>
      sql({
        op: "related",
        resource: "team",
        relation: "lead",
        field: "folder_id",
        depth: 0,
        hops: [{ resource: "folder", link: "team" }],
      }),
    ).toThrow("a related condition with link hops needs the policy resources");
  });
});

describe("condition walkers and flags", () => {
  it("lists context refs and function names", () => {
    const condition: Condition = {
      op: "and",
      conditions: [
        { op: "eq", field: "a", value: { ref: "context.ip" } },
        { op: "in", field: "b", value: [{ ref: "context" }, "x"] },
        { op: "not", condition: { op: "isNull", field: "c", value: true } },
        {
          op: "sqlFunction",
          name: "f",
          args: [{ ref: "context.org" }],
          twin: {
            op: "or",
            conditions: [{ op: "eq", field: "d", value: { ref: "context.d" } }],
          },
        },
        { op: "memberOf", scope: "org", field: "org_id", roles: [] },
      ],
    };
    expect(contextRefs(condition)).toStrictEqual([
      "context.ip",
      "context",
      "context.org",
      "context.d",
    ]);
    expect(contextRefs(undefined)).toStrictEqual([]);
    expect(sqlFunctionNames(condition)).toStrictEqual(["f"]);
  });

  it("parses --memberships with defaults and an expiry column", () => {
    expect(parseMembershipsFlag("")).toBeUndefined();
    expect(parseMembershipsFlag("members")).toStrictEqual({
      scopes: {
        tenant: {
          table: "members",
          columns: { tenant: "tenant_id" },
          user: "user_id",
          role: "role",
        },
      },
    });
    expect(parseMembershipsFlag("members:org, uid, r, until")).toStrictEqual({
      scopes: {
        tenant: {
          table: "members",
          columns: { tenant: "org" },
          user: "uid",
          role: "r",
          expiresAt: "until",
        },
      },
    });
  });

  it("ands two optional conditions", () => {
    const a: Condition = { op: "eq", field: "a", value: 1 };
    expect(andConditions(undefined, a)).toBe(a);
    expect(andConditions(a, undefined)).toBe(a);
    expect(andConditions(a, a)).toStrictEqual({
      op: "and",
      conditions: [a, a],
    });
  });

  it("maps a scope table only with the scope column", () => {
    expect(
      scopeTable(
        ctx({
          memberships: {
            scopes: { team: { table: "t", user: "u", role: "r" } },
          },
        }),
        "team",
      ),
    ).toBeUndefined();
  });
});
