import { parse } from "pgsql-parser";
import { describe, expect, it, vi } from "vitest";

import type { RolePermission } from "../../src/cli/rls/helpers.ts";
import type { RlsMemberships } from "../../src/cli/types.ts";

import {
  conditionFromAst,
  helperGrants,
} from "../../src/cli/rls/import-ast.ts";
import { seedFromRow, seedsFromSql } from "../../src/cli/rls/import-seeds.ts";

vi.mock(import("pgsql-parser"), async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, parse: vi.fn<typeof actual.parse>(actual.parse) };
});

const PRINCIPAL = { ref: "principal.id" };

async function condition(
  sql: string,
  options: {
    readonly memberships?: RlsMemberships;
    readonly functions?: Parameters<typeof conditionFromAst>[2];
    readonly seeds?: readonly RolePermission[];
  } = {},
): Promise<{
  readonly mapped: unknown;
  readonly unmapped: string[];
  readonly joins: string[];
}> {
  const unmapped: string[] = [];
  const joins: string[] = [];
  const mapped = await conditionFromAst(
    sql,
    options.memberships,
    options.functions,
    unmapped,
    joins,
    options.seeds,
  );
  return { mapped, unmapped, joins };
}

/**
 * Replaces the next parse with a hand-built AST, the shape older libpg-query
 * releases return.
 */
function nextParse(ast: unknown): void {
  // SAFETY: the importer reads the AST through runtime guards only, so any JSON shape is a valid test input.
  vi.mocked(parse).mockResolvedValueOnce(ast as never);
}

function legacyWhere(where: unknown): unknown {
  return [{ RawStmt: { stmt: { SelectStmt: { whereClause: where } } } }];
}

const str = (value: string) => ({ String: { str: value } });
const col = (name: string) => ({ ColumnRef: { fields: [str(name)] } });
const fn = (name: string, args?: readonly unknown[]) => ({
  FuncCall: { funcname: name.split(".").map(str), args },
});
const op = (name: string, lexpr: unknown, rexpr: unknown) => ({
  A_Expr: { name: [str(name)], lexpr, rexpr },
});
const select = (val: unknown, from?: string, whereClause?: unknown) => ({
  SelectStmt: {
    targetList: [{ ResTarget: { val } }],
    ...(from === undefined
      ? {}
      : { fromClause: [{ RangeVar: { relname: from } }] }),
    ...(whereClause === undefined ? {} : { whereClause }),
  },
});

describe("conditionFromAst comparisons", () => {
  it.each([
    ['"n" = 0', { op: "eq", field: "n", value: 0 }],
    ['"flag" = false', { op: "eq", field: "flag", value: false }],
    ['"flag" = true', { op: "eq", field: "flag", value: true }],
    ['"n" <> 2', { op: "ne", field: "n", value: 2 }],
    ['"n" > 2', { op: "gt", field: "n", value: 2 }],
    ['"n" >= 2', { op: "gte", field: "n", value: 2 }],
    ['"n" < 2', { op: "lt", field: "n", value: 2 }],
    ['"n" <= 2', { op: "lte", field: "n", value: 2 }],
    ["\"s\" = 'x'::text", { op: "eq", field: "s", value: "x" }],
    ['"s" = null', { op: "eq", field: "s", value: null }],
    ['auth.uid() = "owner"', { op: "eq", field: "owner", value: PRINCIPAL }],
    ['"owner" = auth.uid()', { op: "eq", field: "owner", value: PRINCIPAL }],
    [
      '"owner" = (select "permdock".permdock_user_id())',
      { op: "eq", field: "owner", value: PRINCIPAL },
    ],
    [
      '"owner" = (select authz.permdock_user_id())',
      { op: "eq", field: "owner", value: PRINCIPAL },
    ],
    [
      "\"owner\" = (select current_setting('app.user_id'))",
      { op: "eq", field: "owner", value: PRINCIPAL },
    ],
    [
      "\"org\" = (auth.jwt() ->> 'org')",
      { op: "eq", field: "org", value: { ref: "principal.claim.org" } },
    ],
    [
      "\"org\" = ((select auth.session()) -> 'org')",
      { op: "eq", field: "org", value: { ref: "principal.claim.org" } },
    ],
    ['lower("a") is null', undefined],
  ])("maps %s", async (sql, expected) => {
    const { mapped } = await condition(sql);
    expect(mapped).toStrictEqual(
      expected ?? { op: "opaque", sql, fingerprint: expect.any(String) },
    );
  });

  it.each([
    ["1 = 1"],
    ['"a" = random()'],
    ['"a" = ("b" || \'x\')'],
    ['"a" = ("meta" ->> \'org\')'],
    ["\"a\" = ((select auth.uid()) ->> 'org')"],
    ["\"a\" = ((select other()) ->> 'org')"],
    ['"a" = (auth.jwt() ->> 1)'],
    ["\"a\" = current_setting('app.role')"],
    ['"a" = current_setting()'],
    ['"a" = 1.5'],
    ["\"a\" like 'x%'"],
    ["a = = 1"],
  ])("keeps %s opaque", async (sql) => {
    const { mapped } = await condition(sql);
    expect(mapped).toStrictEqual({
      op: "opaque",
      sql,
      fingerprint: expect.stringMatching(/^[0-9a-f]{16}$/u),
    });
  });

  it("treats an empty expression as always true", async () => {
    const { mapped } = await condition("  ");
    expect(mapped).toStrictEqual({ op: "eq", field: "_", value: true });
  });
});

describe("conditionFromAst compounds", () => {
  it("maps not and keeps an unmappable branch opaque", async () => {
    const { mapped } = await condition('not ("a" = 1)');
    expect(mapped).toStrictEqual({
      op: "not",
      condition: { op: "eq", field: "a", value: 1 },
    });
    const notUnmapped = await condition('not (foo("a"))');
    expect(notUnmapped.mapped).toMatchObject({ op: "opaque" });
    expect(notUnmapped.unmapped).toStrictEqual(["foo"]);
    const partial = await condition('"a" = 1 and foo("b")');
    expect(partial.mapped).toMatchObject({ op: "opaque" });
    expect(partial.unmapped).toStrictEqual(["foo"]);
  });
});

describe("conditionFromAst functions", () => {
  const twin = { op: "eq", field: "owner", value: PRINCIPAL };

  it("reads arguments when the mapping lists none", async () => {
    const { mapped } = await condition(
      "job_permitted(\"id\", auth.uid(), current_setting('app.user_id'), 'x', 3, now())",
      { functions: { job_permitted: { twin } } },
    );
    expect(mapped).toStrictEqual({
      op: "sqlFunction",
      name: "job_permitted",
      args: [{ field: "id" }, PRINCIPAL, PRINCIPAL, "x", 3],
      twin,
    });
  });

  it("matches a schema-qualified call by its full or its short name", async () => {
    const { mapped } = await condition("app.job_permitted()", {
      functions: { "app.job_permitted": { twin } },
    });
    expect(mapped).toStrictEqual({
      op: "sqlFunction",
      name: "app.job_permitted",
      args: [],
      twin,
    });
    expect(
      (
        await condition('app.job_permitted("id")', {
          functions: { job_permitted: { twin, args: ["id"] } },
        })
      ).mapped,
    ).toMatchObject({ op: "sqlFunction", args: [{ field: "id" }] });
  });

  it("records an unknown function even when functions are configured", async () => {
    const { unmapped } = await condition('other("id")', {
      functions: { job_permitted: { twin } },
    });
    expect(unmapped).toStrictEqual(["other"]);
  });

  it("reads a set function call as sqlFunction with set", async () => {
    const { mapped } = await condition(
      `"id" in (select app.job_permitted('read', auth.uid()))`,
      { functions: { job_permitted: { twin } } },
    );
    expect(mapped).toStrictEqual({
      op: "sqlFunction",
      name: "app.job_permitted",
      args: ["read", PRINCIPAL],
      set: { column: "id" },
      twin,
    });
    expect(
      (
        await condition('"id" = any (select app.job_permitted())', {
          functions: { "app.job_permitted": { twin } },
        })
      ).mapped,
    ).toStrictEqual({
      op: "sqlFunction",
      name: "app.job_permitted",
      args: [],
      set: { column: "id" },
      twin,
    });
  });

  it.each([
    `"id" = (select app.job_permitted('read'))`,
    `"id" in (select app.job_permitted() from file)`,
    `"id" in (select app.job_permitted(), app.other())`,
    `"id" in (select app.job_permitted('read') where true)`,
    `"id" in (select app.job_permitted('read') group by 1)`,
    `"id" in (select app.job_permitted('read') having true)`,
    `"id" in (with x as (select 1) select app.job_permitted('read'))`,
    `"id" in (select app.job_permitted('read') union all select app.job_permitted('read'))`,
  ])("keeps the non-set shape %s opaque", async (sql) => {
    const { mapped, unmapped } = await condition(sql, {
      functions: { job_permitted: { twin } },
    });
    expect(mapped).toMatchObject({ op: "opaque" });
    expect(unmapped).toStrictEqual([]);
  });

  it("keeps a set call with non-array args opaque", async () => {
    nextParse(
      legacyWhere({
        SubLink: {
          subLinkType: "ANY_SUBLINK",
          testexpr: col("id"),
          subselect: {
            SelectStmt: {
              targetList: [
                {
                  ResTarget: {
                    val: {
                      FuncCall: {
                        funcname: [str("app"), str("job_permitted")],
                        args: "bad",
                      },
                    },
                  },
                },
              ],
            },
          },
        },
      }),
    );
    const { mapped } = await condition("ignored", {
      functions: { job_permitted: { twin } },
    });
    expect(mapped).toMatchObject({ op: "opaque" });
  });

  it("keeps a correlated set call and an unmapped one opaque", async () => {
    const correlated = await condition(
      `"id" in (select app.job_permitted("id"))`,
      { functions: { job_permitted: { twin } } },
    );
    expect(correlated.mapped).toStrictEqual({
      op: "opaque",
      sql: `"id" in (select app.job_permitted("id"))`,
      fingerprint: expect.any(String),
    });
    expect(correlated.unmapped).toStrictEqual([]);
    const unmapped = await condition(`"id" in (select other('read'))`, {
      functions: { job_permitted: { twin } },
    });
    expect(unmapped.unmapped).toStrictEqual(["other"]);
  });
});

describe("conditionFromAst memberships and helpers", () => {
  const scoped: RlsMemberships = {
    scopes: {
      project: {
        table: "project_members",
        user: "user_id",
        role: "role",
        columns: { project: "project_id" },
      },
      unmappedScope: { table: "project_members", user: "u", role: "r" },
      tenant: {
        table: "org_members",
        user: "user_id",
        role: "role",
        columns: { tenant: "tenant_id" },
      },
      team: {
        table: "team_members",
        user: "user_id",
        role: "role",
        columns: { team: "team_id" },
      },
    },
  };

  it.each([
    [
      'exists (select 1 from project_members m where m.project_id = "projectId" and m.user_id = auth.uid())',
      { op: "memberOf", scope: "project", field: "projectId", roles: [] },
    ],
    [
      '"org_id" in (select tenant_id from org_members where user_id = (select auth.uid()))',
      { op: "memberOf", scope: "tenant", field: "org_id", roles: [] },
    ],
    [
      "true = exists (select 1 from team_members t where t.team_id = tasks.team_id and t.user_id = auth.uid())",
      { op: "memberOf", scope: "team", field: "team_id", roles: [] },
    ],
    [
      "exists (select 1 from org_members m where m.tenant_id = docs.org_id and m.user_id = auth.uid() and m.role = 'owner')",
      { op: "memberOf", scope: "tenant", field: "org_id", roles: ["owner"] },
    ],
    [
      "exists (select 1 from org_members m where m.tenant_id = docs.org_id and m.user_id = auth.uid() and m.role in ('owner', 'admin'))",
      {
        op: "memberOf",
        scope: "tenant",
        field: "org_id",
        roles: ["owner", "admin"],
      },
    ],
    [
      '"team_id" in (select member_team_ids())',
      { op: "memberOf", scope: "team", field: "team_id", roles: [] },
    ],
  ])("maps %s", async (sql, expected) => {
    const { mapped } = await condition(sql, { memberships: scoped });
    expect(mapped).toStrictEqual(expected);
  });

  it.each([
    ["no user binding", "exists (select 1 from project_members)"],
    [
      "no row correlation",
      "exists (select 1 from org_members m where m.user_id = auth.uid())",
    ],
    [
      "a role compared with a non-literal",
      "exists (select 1 from org_members m where m.tenant_id = docs.org_id and m.user_id = auth.uid() and m.role = docs.level)",
    ],
    [
      "an unread predicate",
      "exists (select 1 from org_members m where m.tenant_id = docs.org_id and m.user_id = auth.uid() and m.seats > 3)",
    ],
    [
      "an or inside the subquery",
      "exists (select 1 from org_members m where m.tenant_id = docs.org_id and (m.user_id = auth.uid() or m.role = 'owner'))",
    ],
    [
      "an in-subquery returning a non-scope column",
      '"org_id" in (select user_id from org_members where user_id = auth.uid())',
    ],
  ])("keeps a membership subquery with %s opaque", async (_label, sql) => {
    const { mapped } = await condition(sql, { memberships: scoped });
    expect(mapped).toMatchObject({ op: "opaque" });
  });

  it("records the table of an unknown membership subquery as a join", async () => {
    const { mapped, joins } = await condition("exists (select 1 from grants)", {
      memberships: scoped,
    });
    expect(mapped).toMatchObject({ op: "opaque" });
    expect(joins).toStrictEqual(["grants"]);
    expect(
      (await condition("exists (select 1 from grants)")).joins,
    ).toStrictEqual(["grants"]);
  });

  it.each([
    "exists (select 1)",
    '"x" in (select a, b from t)',
    "\"x\" in (select permdock_has('k'))",
    "(select permitted_team_ids('k'))",
    "1 in (select permitted_team_ids('k'))",
    "1 in (select member_team_ids())",
    "\"x\" in (select member_team_ids('a'))",
    '"x" in (select other_ids())',
    "\"x\" in (select permitted_team_ids('a', 'b'))",
    "permdock_has(1)",
  ])("keeps %s opaque", async (sql) => {
    const { mapped } = await condition(sql);
    expect(mapped).toMatchObject({ op: "opaque" });
  });

  it("maps helper calls with the seeded roles", async () => {
    const seeds: RolePermission[] = [
      {
        role: "editor",
        permission: "doc.read",
        grantKey: "doc.read",
        scope: "team",
        effect: "allow",
      },
      {
        role: "editor",
        permission: "doc.read",
        grantKey: "doc.read",
        scope: "team",
        effect: "allow",
      },
    ];
    const { mapped } = await condition(
      "\"team_id\" in (select permitted_team_ids('doc.read'))",
      { seeds },
    );
    expect(mapped).toStrictEqual({
      op: "memberOf",
      scope: "team",
      field: "team_id",
      roles: ["editor"],
    });
    expect(
      (await condition("public.permdock_has('it''s')")).mapped,
    ).toStrictEqual({
      op: "opaque",
      sql: "(select permdock_has('it''s'))",
      fingerprint: expect.any(String),
    });
  });
});

describe(helperGrants, () => {
  const seeds: RolePermission[] = [
    {
      role: "admin",
      permission: "doc.read",
      grantKey: "doc.read",
      scope: "global",
      effect: "allow",
    },
    {
      role: "editor",
      permission: "doc.read",
      grantKey: "doc.read#2",
      scope: "team",
      effect: "allow",
    },
  ];

  it("is empty without SQL or without helper calls", async () => {
    expect(
      await helperGrants(undefined, undefined, undefined, seeds),
    ).toStrictEqual([]);
    expect(
      await helperGrants("a = = 1", undefined, undefined, seeds),
    ).toStrictEqual([]);
    expect(
      await helperGrants('"a" = 1', undefined, undefined, seeds),
    ).toStrictEqual([]);
  });

  it("reads each OR branch with its row condition", async () => {
    const grants = await helperGrants(
      `(select permdock_has('doc.read')) or ("team_id" in (select permitted_team_ids('doc.read#2')) and "a" = 1 and "b" = 2) or ("team_id" in (select permitted_team_ids('doc.write#3')) and foo())`,
      undefined,
      undefined,
      seeds,
    );
    expect(grants).toStrictEqual([
      {
        key: "doc.read",
        permission: "doc.read",
        scope: "global",
        roles: ["admin"],
      },
      {
        key: "doc.read#2",
        permission: "doc.read",
        scope: "team",
        roles: ["editor"],
        where: {
          op: "and",
          conditions: [
            { op: "eq", field: "a", value: 1 },
            { op: "eq", field: "b", value: 2 },
          ],
        },
      },
      {
        key: "doc.write#3",
        permission: "doc.write",
        scope: "team",
        roles: [],
        where: {
          op: "opaque",
          sql: expect.any(String),
          fingerprint: expect.any(String),
        },
      },
    ]);
  });

  it("reads a restrictive policy through its outer not", async () => {
    expect(
      await helperGrants(
        `not ("team_id" in (select permitted_team_ids('doc.read#2')) and "a" = 1)`,
        undefined,
        undefined,
        seeds,
      ),
    ).toStrictEqual([
      {
        key: "doc.read#2",
        permission: "doc.read",
        scope: "team",
        roles: ["editor"],
        where: { op: "eq", field: "a", value: 1 },
      },
    ]);
  });
});

describe("seedFromRow and seedsFromSql", () => {
  it.each([
    [{ role: "r", permission: "p", grant_key: "p", scope: "Team" }],
    [{ role: "r", permission: "p", grant_key: "p", scope: 3 }],
    [{ role: "r", permission: "p", scope: "team" }],
    [{ role: "r", grant_key: "p", scope: "team" }],
    [{ permission: "p", grant_key: "p", scope: "team" }],
  ])("refuses %j", (row) => {
    expect(seedFromRow(row)).toBeUndefined();
  });

  it("defaults the effect to allow", () => {
    expect(
      seedFromRow({
        role: "r",
        permission: "p",
        grant_key: "p#1",
        scope: "team",
        effect: "x",
      }),
    ).toStrictEqual({
      role: "r",
      permission: "p",
      grantKey: "p#1",
      scope: "team",
      effect: "allow",
    });
  });

  it("reads role_permissions inserts and skips everything else", async () => {
    const sql = `
insert into public.role_permissions (role, permission, grant_key, scope, effect, extra)
values ('admin', 'doc.read', 'doc.read', 'global', 'deny', 'x'), ('bad', 'doc.read', 'doc.read', 'Bad', 'allow', 'x');
insert into public.role_permissions select * from staging;
insert into public.role_permissions values ('a', 'b', 'c', 'd', 'allow');
insert into other (a) values (1);
select 1;
`;
    expect(await seedsFromSql(sql)).toStrictEqual([
      {
        role: "admin",
        permission: "doc.read",
        grantKey: "doc.read",
        scope: "global",
        effect: "deny",
      },
    ]);
    expect(await seedsFromSql("insert into (")).toStrictEqual([]);
  });
});

describe("legacy parser shapes", () => {
  it("reads str strings, flat constants and numeric enums", async () => {
    nextParse(
      legacyWhere({
        BoolExpr: {
          boolop: 0,
          args: [
            op("=", col("a"), { A_Const: { sval: "x" } }),
            op("=", col("b"), { A_Const: { ival: 7 } }),
            op("=", col("c"), { A_Const: { boolval: true } }),
            op(
              "=",
              { ColumnRef: { fields: [{ str: "d" }] } },
              { A_Const: { isnull: true } },
            ),
            op("=", { ColumnRef: { fields: [{ sval: "e" }] } }, fn("auth.uid")),
            { NullTest: { arg: col("f"), nulltesttype: 0 } },
            { NullTest: { arg: col("g") } },
            { NullTest: { arg: col("h"), nulltesttype: 1 } },
            {
              BoolExpr: {
                boolop: 1,
                args: [
                  {
                    BoolExpr: {
                      boolop: 2,
                      args: [op("<>", col("i"), { A_Const: { ival: 1 } })],
                    },
                  },
                ],
              },
            },
          ],
        },
      }),
    );
    const { mapped } = await condition("legacy");
    expect(mapped).toStrictEqual({
      op: "and",
      conditions: [
        { op: "eq", field: "a", value: "x" },
        { op: "eq", field: "b", value: 7 },
        { op: "eq", field: "c", value: true },
        { op: "eq", field: "d", value: null },
        { op: "eq", field: "e", value: PRINCIPAL },
        { op: "isNull", field: "f", value: true },
        { op: "isNull", field: "g", value: true },
        { op: "isNull", field: "h", value: false },
        {
          op: "or",
          conditions: [
            { op: "not", condition: { op: "ne", field: "i", value: 1 } },
          ],
        },
      ],
    });
  });

  it("reads a role list given as an array and refuses an empty and", async () => {
    const memberships: RlsMemberships = {
      scopes: {
        tenant: {
          table: "org_members",
          user: "u",
          role: "r",
          columns: { tenant: "org" },
        },
      },
    };
    const exists = (where: unknown) => ({
      SubLink: {
        subLinkType: 0,
        subselect: select({ A_Const: { ival: 1 } }, "org_members", where),
      },
    });
    nextParse(
      legacyWhere(
        exists({
          BoolExpr: {
            boolop: 0,
            args: [
              op("=", col("org"), col("org_id")),
              op("=", col("u"), fn("auth.uid")),
              {
                A_Expr: {
                  kind: 7,
                  name: [str("=")],
                  lexpr: col("r"),
                  rexpr: [{ A_Const: { sval: { sval: "owner" } } }],
                },
              },
            ],
          },
        }),
      ),
    );
    const { mapped } = await condition("legacy", { memberships });
    expect(mapped).toStrictEqual({
      op: "memberOf",
      scope: "tenant",
      field: "org_id",
      roles: ["owner"],
    });
    nextParse(legacyWhere(exists({ BoolExpr: { boolop: 0 } })));
    expect((await condition("legacy", { memberships })).mapped).toMatchObject({
      op: "opaque",
    });
    nextParse(legacyWhere(op("=", col("org"), [select(fn("ids"))])));
    expect((await condition("legacy", { memberships })).mapped).toMatchObject({
      op: "opaque",
    });
  });

  it("reads numeric sublink kinds and IN lists given as arrays", async () => {
    const memberships: RlsMemberships = {
      scopes: {
        tenant: {
          table: "org_members",
          user: "u",
          role: "r",
          columns: { tenant: "org" },
        },
      },
    };
    nextParse(
      legacyWhere({
        BoolExpr: {
          boolop: 0,
          args: [
            {
              SubLink: {
                subLinkType: 0,
                subselect: select({ A_Const: { ival: 1 } }, "org_members", {
                  BoolExpr: {
                    boolop: 0,
                    args: [
                      op("=", col("org"), col("org")),
                      op("=", col("u"), fn("auth.uid")),
                    ],
                  },
                }),
              },
            },
            op("=", col("org"), [
              select(
                col("org"),
                "org_members",
                op("=", col("u"), fn("auth.uid")),
              ),
            ]),
            {
              SubLink: {
                subLinkType: 2,
                testexpr: col("team_id"),
                subselect: select(
                  fn("permitted_team_ids", [{ A_Const: { sval: "k" } }]),
                ),
              },
            },
            {
              SubLink: {
                subLinkType: 4,
                subselect: select(
                  fn("permdock_has", [{ A_Const: { sval: "g" } }]),
                ),
              },
            },
            {
              SubLink: {
                subLinkType: 2,
                testexpr: col("team_id"),
                subselect: select(fn("member_team_ids")),
              },
            },
          ],
        },
      }),
    );
    const { mapped } = await condition("legacy", { memberships });
    expect(mapped).toStrictEqual({
      op: "and",
      conditions: [
        { op: "memberOf", scope: "tenant", field: "org", roles: [] },
        { op: "memberOf", scope: "tenant", field: "org", roles: [] },
        { op: "memberOf", scope: "team", field: "team_id", roles: [] },
        {
          op: "opaque",
          sql: "(select permdock_has('g'))",
          fingerprint: expect.any(String),
        },
        { op: "memberOf", scope: "team", field: "team_id", roles: [] },
      ],
    });
  });

  it.each([
    ["a BoolExpr without args", { BoolExpr: { boolop: 0 } }],
    ["a not without args", { BoolExpr: { boolop: 2, args: [] } }],
    ["a scalar", 7],
    [
      "an operator without a name",
      { A_Expr: { lexpr: col("a"), rexpr: { A_Const: { ival: 1 } } } },
    ],
    [
      "a function name part that is not a string",
      op("=", col("a"), fn("x", [])),
    ],
    [
      "a sublink over a non-table relation",
      {
        SubLink: {
          subLinkType: 0,
          subselect: { SelectStmt: { fromClause: [{ RangeVar: {} }] } },
        },
      },
    ],
    [
      "an empty column reference",
      op("=", { ColumnRef: { fields: [] } }, { A_Const: { ival: 1 } }),
    ],
    [
      "a constant of an unknown kind",
      op("=", col("a"), { A_Const: { fval: "1.5" } }),
    ],
    [
      "a non-number ival",
      op("=", col("a"), { A_Const: { ival: { ival: "1" } } }),
    ],
    [
      "a non-boolean boolval",
      op("=", col("a"), { A_Const: { boolval: { boolval: 1 } } }),
    ],
  ])("keeps %s opaque", async (_label, where) => {
    nextParse(legacyWhere(where));
    const { mapped } = await condition("legacy");
    expect(mapped).toMatchObject({ op: "opaque" });
  });

  it("reads a function name with an unreadable part as unmapped", async () => {
    nextParse(legacyWhere({ FuncCall: { funcname: [str("app"), 7] } }));
    expect((await condition("legacy")).unmapped).toStrictEqual(["app."]);
  });

  it("reads seeds from RawStmt-wrapped inserts and skips malformed value lists", async () => {
    const row = (values: readonly string[]) => ({
      List: { items: values.map((value) => ({ A_Const: { sval: value } })) },
    });
    nextParse({
      stmts: [
        {
          RawStmt: {
            stmt: {
              InsertStmt: {
                relation: { relname: "role_permissions" },
                cols: ["role", "permission", "grant_key", "scope"].map(
                  (name) => ({ ResTarget: { name } }),
                ),
                selectStmt: {
                  SelectStmt: {
                    valuesLists: [
                      row(["r", "p", "p", "team"]),
                      { List: {} },
                      3,
                    ],
                  },
                },
              },
            },
          },
        },
      ],
    });
    expect(await seedsFromSql("legacy")).toStrictEqual([
      {
        role: "r",
        permission: "p",
        grantKey: "p",
        scope: "team",
        effect: "allow",
      },
    ]);
    nextParse({ unexpected: true });
    expect(await seedsFromSql("legacy")).toStrictEqual([]);
  });
});

describe("clock conditions", () => {
  it.each([
    [
      "starts_at > now() + interval '1 day'",
      "gt",
      { clock: "after", duration: "P1D" },
    ],
    [
      "starts_at >= (now() + interval '24 hours')::timestamptz",
      "gte",
      { clock: "after", duration: "PT24H" },
    ],
    [
      "created_at > now() - interval '30 days'",
      "gt",
      { clock: "before", duration: "P30D" },
    ],
    [
      "created_at > (select now() - interval '1 year 2 mons')",
      "gt",
      { clock: "before", duration: "P1Y2M" },
    ],
    ["retain_until > now()", "gt", { clock: "now" }],
    ["now() < retain_until", "gt", { clock: "now" }],
    ["expires_at <= current_timestamp", "lte", { clock: "now" }],
  ])("reads %s as a clock, not opaque", async (sql, operator, value) => {
    const { mapped } = await condition(sql);
    expect(mapped).toStrictEqual({
      op: operator,
      field: /[a-z_]+_(?:at|until)/u.exec(sql)?.[0],
      value,
    });
  });

  it("keeps an interval it cannot read opaque", async () => {
    const { mapped } = await condition("starts_at > now() + interval '-1 day'");
    expect(mapped).toMatchObject({ op: "opaque" });
  });
});
