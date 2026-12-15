import type { Results } from "@electric-sql/pglite";
import type { SQL } from "drizzle-orm";

import { PGlite } from "@electric-sql/pglite";
import {
  boolean as pgBoolean,
  doublePrecision,
  PgDialect,
  pgTable,
  text,
  timestamp,
} from "drizzle-orm/pg-core";
import { asyncProperty } from "fast-check";
import {
  DummyDriver,
  Kysely,
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
} from "kysely";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { Condition } from "../../src/conditions/ast.ts";
import type { GeneratedSubject, Row } from "../support/arbitraries.ts";

import { arrayColumnsOf, columnTypesOf } from "../../src/cli/sql/columns.ts";
import { compileConditionSql } from "../../src/cli/sql/conditions.ts";
import { helperSchema, quoteIdent } from "../../src/cli/sql/quote.ts";
import { SESSION_LIVE_HELPER } from "../../src/cli/sql/subject.ts";
import { evaluateCondition } from "../../src/conditions/condition-evaluate.ts";
import { normalizeWhere } from "../../src/conditions/normalize.ts";
import { scopeList } from "../../src/core/scopes.ts";
import { toWhere as drizzleWhere } from "../../src/drizzle/to-where.ts";
import { toWhere as kyselyWhere } from "../../src/kysely/to-where.ts";
import { toWhere as prismaWhere } from "../../src/prisma/to-where.ts";
import {
  conditionArbitrary,
  GENERATED_OPS,
  opsOf,
  rowsArbitrary,
  subjectArbitrary,
  TABLE_COLUMNS,
  TABLE_SCHEMA,
} from "../support/arbitraries.ts";
import { assertAsyncProperty, propertyTimeout } from "../support/property.ts";

/**
 * Invariant 6 as a search: on every generated condition, subject and set of
 * rows, the in-process evaluator, the JSON form, the Drizzle, Kysely and Prisma
 * `where` forms and the RLS SQL select the same rows. Every form but the
 * evaluator runs on PGlite, so no Docker is needed.
 */

const RUNS = 150;
const NOW = 1_797_292_800;

const rlsContext: RlsSqlContext = {
  dialect: "supabase",
  scopes: scopeList(undefined),
  tenantClaim: "tenant_id",
  gucPrefix: "app",
  columnTypes: columnTypesOf(TABLE_SCHEMA),
  arrayColumns: arrayColumnsOf(TABLE_SCHEMA),
  inlineFunctions: true,
  // The generated helper reads `auth.uid()` as a uuid; the parity table keys
  // subjects by text, so the claim is read as it is.
  subjectId: "((select auth.jwt()) ->> 'sub')",
};

const SETUP = `
create schema if not exists auth;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create schema if not exists ${quoteIdent(helperSchema(rlsContext))};
create function ${quoteIdent(helperSchema(rlsContext))}.${SESSION_LIVE_HELPER}() returns boolean
language sql stable as $$
  select coalesce((auth.jwt() ->> 'live')::boolean, false)
$$;
create table r (
  id text primary key,
  ${Object.entries(TABLE_COLUMNS)
    .map(([name, type]) => `${quoteIdent(name)} ${type}`)
    .join(",\n  ")}
);
`;

const table = pgTable("r", {
  id: text("id").primaryKey(),
  s: text("s"),
  n: doublePrecision("n"),
  b: pgBoolean("b"),
  at: timestamp("at", { withTimezone: true, mode: "date" }),
  tags: text("tags").array(),
});

const dialect = new PgDialect();

const kysely = new Kysely<Record<string, never>>({
  dialect: {
    createAdapter: () => new PostgresAdapter(),
    createDriver: () => new DummyDriver(),
    createIntrospector: (db) => new PostgresIntrospector(db),
    createQueryCompiler: () => new PostgresQueryCompiler(),
  },
});

type Query = { readonly sql: string; readonly params: readonly unknown[] };

/**
 * A Prisma `where` object as the SQL Prisma runs for it on Postgres: `not` is
 * `<>`, `NOT` is `NOT (...)`, `contains` is `LIKE` with the pattern as given,
 * `has` is `@> ARRAY[...]`, `{ OR: [] }` is false and `{}` is true.
 */
function prismaSql(where: unknown, params: unknown[]): string {
  if (where === null || typeof where !== "object") {
    throw new TypeError(`unexpected Prisma where ${String(where)}`);
  }
  const bind = (value: unknown): string => {
    params.push(value);
    return `$${String(params.length)}`;
  };
  const parts: string[] = [];
  for (const [key, value] of Object.entries(where)) {
    if (key === "AND" || key === "OR") {
      // SAFETY: toWhere writes AND and OR as arrays of where objects.
      const items = (value as readonly unknown[]).map(
        (item) => `(${prismaSql(item, params)})`,
      );
      parts.push(
        items.length === 0
          ? key === "AND"
            ? "true"
            : "false"
          : items.join(key === "AND" ? " and " : " or "),
      );
      continue;
    }
    if (key === "NOT") {
      parts.push(`not (${prismaSql(value, params)})`);
      continue;
    }
    const column = `"r".${quoteIdent(key)}`;
    // SAFETY: toWhere writes each field's filters as an object.
    for (const [filter, operand] of Object.entries(value as object)) {
      switch (filter) {
        case "equals":
          parts.push(
            operand === null
              ? `${column} is null`
              : `${column} = ${bind(operand)}`,
          );
          break;
        case "not":
          parts.push(
            operand === null
              ? `${column} is not null`
              : `${column} <> ${bind(operand)}`,
          );
          break;
        case "gt":
          parts.push(`${column} > ${bind(operand)}`);
          break;
        case "gte":
          parts.push(`${column} >= ${bind(operand)}`);
          break;
        case "lt":
          parts.push(`${column} < ${bind(operand)}`);
          break;
        case "lte":
          parts.push(`${column} <= ${bind(operand)}`);
          break;
        case "in":
        case "notIn": {
          // SAFETY: toWhere writes in and notIn with a non-empty array.
          const list = (operand as readonly unknown[]).map(bind).join(", ");
          parts.push(
            `${column} ${filter === "in" ? "in" : "not in"} (${list})`,
          );
          break;
        }
        case "contains":
          parts.push(`${column} like '%' || ${bind(operand)} || '%'`);
          break;
        case "has":
          parts.push(`${column} @> array[${bind(operand)}]::text[]`);
          break;
        default:
          throw new TypeError(`unexpected Prisma filter ${filter}`);
      }
    }
  }
  return parts.length === 0 ? "true" : parts.join(" and ");
}

function backends(
  condition: Condition,
  subject: GeneratedSubject,
): Readonly<Record<string, () => Query>> {
  const now = { epochMilliseconds: NOW * 1000 };
  return {
    rls: () => ({
      sql: `select id from r where ${compileConditionSql(condition, rlsContext)}`,
      params: [],
    }),
    drizzle: () => {
      const where: SQL = drizzleWhere(condition, table, { subject, now });
      const query = dialect.sqlToQuery(where);
      return {
        sql: `select id from r where ${query.sql}`,
        params: query.params,
      };
    },
    kysely: () => {
      const filter = kyselyWhere(condition, "r", {
        subject,
        now,
        listFields: ["tags"],
      });
      // SAFETY: toWhere builds its expression with Kysely's own expression builder.
      const query = kysely
        .selectFrom("r" as never)
        .select("id" as never)
        .where(filter as never)
        .compile();
      return { sql: query.sql, params: query.parameters };
    },
    prisma: () => {
      const params: unknown[] = [];
      const where = prismaWhere(condition, {
        subject,
        now,
        listFields: ["tags"],
      });
      return {
        sql: `select id from r where ${prismaSql(where, params)}`,
        params,
      };
    },
  };
}

function claimsOf(subject: GeneratedSubject): string {
  return JSON.stringify({
    sub: subject.principal.id,
    ...subject.principal.claims,
    live: subject.liveSession === true,
  });
}

let db: PGlite;

async function selected(
  query: Query,
  subject: GeneratedSubject,
): Promise<string[]> {
  await db.exec("begin");
  try {
    await db.query("select set_config('request.jwt.claims', $1, true)", [
      claimsOf(subject),
    ]);
    const result: Results<{ readonly id: string }> = await db.query(
      `${query.sql} order by id`,
      [...query.params],
    );
    return result.rows.map((row) => row.id);
  } finally {
    await db.exec("rollback");
  }
}

async function load(rows: readonly Row[]): Promise<void> {
  await db.exec("truncate r");
  for (const row of rows) {
    await db.query(
      "insert into r (id, s, n, b, at, tags) values ($1, $2, $3, $4, $5, $6)",
      [
        row.id,
        row.s,
        row.n,
        row.b,
        row.at?.toISOString() ?? null,
        row.tags === null ? null : [...row.tags],
      ],
    );
  }
}

function evaluated(
  condition: Condition,
  rows: readonly Row[],
  subject: GeneratedSubject,
): string[] {
  return rows
    .filter((row) => evaluateCondition(condition, row, subject, NOW))
    .map((row) => row.id)
    .toSorted();
}

/** Every form selects the rows the evaluator keeps. */
async function expectParity(
  condition: Condition,
  subject: GeneratedSubject,
  rows: readonly Row[],
): Promise<void> {
  const expected = evaluated(condition, rows, subject);
  const wire: Condition = JSON.parse(JSON.stringify(condition));
  expect(evaluated(wire, rows, subject), "json").toStrictEqual(expected);
  let normalized: Condition | undefined;
  try {
    normalized = normalizeWhere(wire);
  } catch (error) {
    // An empty `and` or `or` is refused at the boundary, which is explicit;
    // the engine builds them only internally.
    expect(String(error)).toMatch(/empty (and|or) condition/u);
  }
  if (normalized !== undefined) {
    expect(evaluated(normalized, rows, subject), "normalized").toStrictEqual(
      expected,
    );
  }
  await load(rows);
  for (const [name, build] of Object.entries(backends(condition, subject))) {
    const query = build();
    const ids = await selected(query, subject);
    expect(ids, `${name}: ${query.sql}`).toStrictEqual(expected);
  }
}

const empty = { id: "r0", s: null, n: null, b: null, at: null, tags: null };
const anybody: GeneratedSubject = {
  principal: { id: "u1", claims: {} },
  context: {},
};

describe("invariant 6: every form of a condition selects the same rows", () => {
  beforeAll(async () => {
    db = new PGlite();
    await db.exec(SETUP);
  });

  afterAll(async () => {
    await db.close();
  });

  it(
    "agrees on generated conditions, subjects and rows",
    async () => {
      const seen = new Set<Condition["op"]>();
      await assertAsyncProperty(
        asyncProperty(
          conditionArbitrary(),
          subjectArbitrary,
          rowsArbitrary,
          async (condition, subject, rows) => {
            for (const op of opsOf(condition)) {
              seen.add(op);
            }
            await expectParity(condition, subject, rows);
          },
        ),
        RUNS,
      );
      expect([...seen].toSorted()).toStrictEqual([...GENERATED_OPS].toSorted());
    },
    propertyTimeout(RUNS),
  );

  // Counterexamples the property found, kept as examples.
  it("ignores a null in a notIn list in RLS, as can() does", async () => {
    await expectParity({ op: "notIn", field: "n", value: [null] }, anybody, [
      { ...empty, n: 0 },
    ]);
  });

  it("compiles an empty and to true in RLS", async () => {
    await expectParity({ op: "and", conditions: [] }, anybody, [empty]);
  });

  it("negates contains on an array holding a null in Drizzle", async () => {
    await expectParity(
      { op: "not", condition: { op: "contains", field: "tags", value: "" } },
      anybody,
      [
        { ...empty, tags: [null] },
        { ...empty, id: "r1" },
      ],
    );
  });
});
