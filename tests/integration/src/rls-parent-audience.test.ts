import type { SQL } from "drizzle-orm";
import type { Permission, WhereResult } from "permdock";
import type { OrmParityCase, OrmParityScenario } from "permdock/testing";

import { PGlite } from "@electric-sql/pglite";
import { boolean, bigint, pgTable, text, uuid } from "drizzle-orm/pg-core";
import { drizzle } from "drizzle-orm/pglite";
import {
  DummyDriver,
  Kysely,
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
  sql,
} from "kysely";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { getPermDock } from "permdock";
import { toWhere as drizzleWhere } from "permdock/drizzle";
import { toWhere as kyselyWhere } from "permdock/kysely";
import { resolveRelated } from "permdock/prisma";
import { testOrmParity } from "permdock/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { AudienceUser } from "../fixtures/parent-audience/policy.ts";
import type { Postgres } from "./support/postgres.ts";

import {
  IDS,
  connections,
  messages,
  permissions,
  policy,
  relations,
  setupSql,
  threads,
  users,
} from "../fixtures/parent-audience/policy.ts";
import { startPostgres } from "./support/postgres.ts";
import {
  jwtClaims,
  readableIds,
  rlsGenerate,
  visibleIds,
} from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/parent-audience");

async function asUser(
  db: Postgres,
  userId: string,
  query: string,
): Promise<readonly string[]> {
  return visibleIds(
    db,
    { role: "authenticated", settings: jwtClaims(userId) },
    query,
  );
}

async function inProcess(
  user: AudienceUser,
  permission: Permission<string, unknown, "instance">,
  rows: readonly { readonly id: string }[],
): Promise<readonly string[]> {
  const permdock = await getPermDock(policy, user, { relations });
  return readableIds(permdock, permission, rows);
}

type PlanNode = {
  readonly "Node Type": string;
  readonly "Actual Loops"?: number;
  readonly "Function Name"?: string;
  readonly "Function Call"?: string;
  readonly Output?: readonly string[];
  readonly Filter?: string;
  readonly "Subplan Name"?: string;
  readonly "Parent Relationship"?: string;
  readonly Plans?: readonly PlanNode[];
};

function flattenPlan(node: PlanNode): readonly PlanNode[] {
  return [node, ...(node.Plans ?? []).flatMap(flattenPlan)];
}

function callsHelper(node: PlanNode, helper: string): boolean {
  return (
    node["Function Name"] === helper ||
    (node["Function Call"]?.includes(`${helper}(`) ?? false) ||
    (node.Output ?? []).some((item) => item.includes(`${helper}(`))
  );
}

describe("parent-audience inheritance, array holders and customer participant edges in RLS", () => {
  let db: Postgres | undefined;
  const dir = mkdtempSync(join(tmpdir(), "permdock-parent-audience-"));
  const out = join(dir, "parent-audience.sql");

  beforeAll(async () => {
    const generated = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    db = await startPostgres([setupSql, readFileSync(out, "utf8")]);
  }, 180_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  it("matches live RLS select policies on thread, array_thread, message and array_message against can()", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const expectedStaff: Record<string, readonly string[]> = {
      admin: [],
      integrationManager: [],
      chatReader: [IDS.thOrg],
      listed: [IDS.thMembers],
      nestedTeam: [IDS.thMembers],
      participant: [IDS.thPrivate, IDS.thRestricted],
      teamParticipant: [IDS.thPrivate],
      revokedStaff: [],
      impersonator: [],
      contactA: [],
      revokedContact: [],
      mixed: [IDS.thOrg],
    };
    const expectedMessages: Record<string, readonly string[]> = {
      admin: [],
      integrationManager: [],
      chatReader: [IDS.msgOrg],
      listed: [IDS.msgMembers],
      nestedTeam: [IDS.msgMembers],
      participant: [IDS.msgPrivate, IDS.msgRestricted],
      teamParticipant: [IDS.msgPrivate],
      revokedStaff: [],
      impersonator: [],
      contactA: [],
      revokedContact: [],
      mixed: [IDS.msgOrg],
    };

    const mismatches: string[] = [];
    for (const user of users) {
      const wantThreads = await inProcess(
        user,
        permissions.thread.read,
        threads,
      );
      const wantArrayThreads = await inProcess(
        user,
        permissions.arrayThread.read,
        threads,
      );
      const wantMessages = await inProcess(
        user,
        permissions.message.read,
        messages,
      );
      const wantArrayMessages = await inProcess(
        user,
        permissions.arrayMessage.read,
        messages,
      );

      const gotThreads = await asUser(
        db,
        user.id,
        "select id::text from public.thread order by id::text",
      );
      const gotArrayThreads = await asUser(
        db,
        user.id,
        "select id::text from public.array_thread order by id::text",
      );
      const gotMessages = await asUser(
        db,
        user.id,
        "select id::text from public.message order by id::text",
      );
      const gotArrayMessages = await asUser(
        db,
        user.id,
        "select id::text from public.array_message order by id::text",
      );

      for (const [label, got, want, explicit] of [
        ["thread", gotThreads, wantThreads, expectedStaff[user.name] ?? []],
        [
          "array_thread",
          gotArrayThreads,
          wantArrayThreads,
          expectedStaff[user.name] ?? [],
        ],
        [
          "message",
          gotMessages,
          wantMessages,
          expectedMessages[user.name] ?? [],
        ],
        [
          "array_message",
          gotArrayMessages,
          wantArrayMessages,
          expectedMessages[user.name] ?? [],
        ],
      ] as const) {
        if (
          JSON.stringify(got) !== JSON.stringify(want) ||
          JSON.stringify(got) !== JSON.stringify(explicit)
        ) {
          mismatches.push(
            `${user.name} ${label}: rls=[${got.join(",")}] can=[${want.join(",")}] expected=[${explicit.join(",")}]`,
          );
        }
      }
    }
    expect(mismatches).toStrictEqual([]);
  });

  it("answers row helpers, candidate subsets and multi-hop connection inheritance identically to can()", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const candidateSubset = [
      IDS.thOrg,
      IDS.thMembers,
      IDS.thPrivate,
      IDS.thCustomerA,
    ];
    const subsetLiteral = `array[${candidateSubset.map((id) => `'${id}'::uuid`).join(", ")}]`;
    const msgSubset = [
      IDS.msgMembers,
      IDS.msgRestricted,
      IDS.msgBlockedThread,
      IDS.msgBlockedConn,
    ];
    const msgSubsetLiteral = `array[${msgSubset.map((id) => `'${id}'::uuid`).join(", ")}]`;

    const mismatches: string[] = [];
    for (const user of users) {
      // Whole-set row helpers for customerRead (kept separate from staff visibility)
      const wantCustThreads = await inProcess(
        user,
        permissions.thread.customerRead,
        threads,
      );
      const gotCustThreads = await asUser(
        db,
        user.id,
        "select r::text as id from permdock.permitted_thread_rows('thread.customerRead') r order by 1",
      );
      const wantCustMessages = await inProcess(
        user,
        permissions.message.customerRead,
        messages,
      );
      const gotCustMessages = await asUser(
        db,
        user.id,
        "select r::text as id from permdock.permitted_message_rows('message.customerRead') r order by 1",
      );
      if (
        JSON.stringify(gotCustThreads) !== JSON.stringify(wantCustThreads) ||
        JSON.stringify(gotCustMessages) !== JSON.stringify(wantCustMessages)
      ) {
        mismatches.push(
          `${user.name} customerRead: threads rls=[${gotCustThreads.join(",")}] can=[${wantCustThreads.join(",")}], msgs rls=[${gotCustMessages.join(",")}] can=[${wantCustMessages.join(",")}]`,
        );
      }

      // Candidate-ID subset on arrayThread.read
      const wantSubset = (
        await inProcess(user, permissions.arrayThread.read, threads)
      ).filter((id) => candidateSubset.includes(id));
      const gotSubset = await asUser(
        db,
        user.id,
        `select r::text as id from permdock.permitted_array_thread_rows('arrayThread.read', ${subsetLiteral}) r order by 1`,
      );
      if (JSON.stringify(gotSubset) !== JSON.stringify(wantSubset)) {
        mismatches.push(
          `${user.name} arrayThread subset: rls=[${gotSubset.join(",")}] can=[${wantSubset.join(",")}]`,
        );
      }

      // Two-hop link inherit (through: ["thread", "connection"]) on message and arrayMessage
      const wantTwoHop = await inProcess(
        user,
        permissions.message.readConnection,
        messages,
      );
      const gotTwoHop = await asUser(
        db,
        user.id,
        "select r::text as id from permdock.permitted_message_rows('message.readConnection') r order by 1",
      );
      const gotTwoHopArray = await asUser(
        db,
        user.id,
        "select r::text as id from permdock.permitted_array_message_rows('arrayMessage.readConnection') r order by 1",
      );
      const gotTwoHopSubset = await asUser(
        db,
        user.id,
        `select r::text as id from permdock.permitted_array_message_rows('arrayMessage.readConnection', ${msgSubsetLiteral}) r order by 1`,
      );
      const wantTwoHopSubset = wantTwoHop.filter((id) =>
        msgSubset.includes(id),
      );
      if (
        JSON.stringify(gotTwoHop) !== JSON.stringify(wantTwoHop) ||
        JSON.stringify(gotTwoHopArray) !== JSON.stringify(wantTwoHop) ||
        JSON.stringify(gotTwoHopSubset) !== JSON.stringify(wantTwoHopSubset)
      ) {
        mismatches.push(
          `${user.name} two-hop: msg=[${gotTwoHop.join(",")}] array=[${gotTwoHopArray.join(",")}] subset=[${gotTwoHopSubset.join(",")}] can=[${wantTwoHop.join(",")}]`,
        );
      }
    }
    expect(mismatches).toStrictEqual([]);

    // Trusted named-user (_rows_for) parity for staff and customer contacts.
    const forNested = await db.admin.query<{ id: string }>(
      `select r::text as id from permdock.permitted_array_thread_rows_for('${IDS.nestedTeam}'::uuid, 'arrayThread.read', '{}'::jsonb) r order by 1`,
    );
    expect(forNested.rows.map((row) => row.id)).toStrictEqual([IDS.thMembers]);
    const forMixedCust = await db.admin.query<{ id: string }>(
      `select r::text as id from permdock.permitted_thread_rows_for('${IDS.mixed}'::uuid, 'thread.customerRead', '{}'::jsonb) r order by 1`,
    );
    expect(forMixedCust.rows.map((row) => row.id)).toStrictEqual([
      IDS.thCustomerB,
    ]);

    // Explicit customer participant assertions: verified contact scope only, no impersonation, no cross-tenant leak.
    expect(
      await asUser(
        db,
        IDS.contactA,
        "select r::text as id from permdock.permitted_thread_rows('thread.customerRead') r order by 1",
      ),
    ).toStrictEqual([IDS.thCustomerA]);
    expect(
      await asUser(
        db,
        IDS.mixed,
        "select r::text as id from permdock.permitted_thread_rows('thread.customerRead') r order by 1",
      ),
    ).toStrictEqual([IDS.thCustomerB]);
    expect(
      await asUser(
        db,
        IDS.impersonator,
        "select r::text as id from permdock.permitted_thread_rows('thread.customerRead') r order by 1",
      ),
    ).toStrictEqual([]);
    expect(
      await asUser(
        db,
        IDS.admin,
        "select r::text as id from permdock.permitted_thread_rows('thread.customerRead') r order by 1",
      ),
    ).toStrictEqual([]);
    expect(
      await asUser(
        db,
        IDS.revokedContact,
        "select r::text as id from permdock.permitted_thread_rows('thread.customerRead') r order by 1",
      ),
    ).toStrictEqual([]);
  });

  it("evaluates parent-audience helpers once per statement rather than per child row", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const pg = db;
    const checkPlan = async (
      table: "thread" | "array_thread" | "message" | "array_message",
      expectedHelpers: readonly string[],
    ) => {
      const result = await pg.as(
        { role: "authenticated", settings: jwtClaims(IDS.nestedTeam) },
        () =>
          pg.tester.query<{
            "QUERY PLAN": readonly { readonly Plan: PlanNode }[];
          }>(
            `explain (analyze, verbose, format json) select id from public.${table}`,
          ),
      );
      const root = result.rows[0]?.["QUERY PLAN"]?.[0]?.Plan;
      expect(root).toBeDefined();
      const all = root === undefined ? [] : flattenPlan(root);
      const helperNodes = all.filter((node) =>
        expectedHelpers.some((helper) => callsHelper(node, helper)),
      );
      expect(helperNodes.length).toBeGreaterThan(0);
      for (const expected of expectedHelpers) {
        const matches = all.filter((node) => callsHelper(node, expected));
        expect(matches.length).toBeGreaterThan(0);
        // Every generated helper must run at most once per statement, never once per child row.
        for (const node of matches) {
          expect(node["Actual Loops"]).toBeLessThanOrEqual(1);
        }
      }
      // No child table scan may invoke a permdock helper inside its per-row Filter.
      for (const node of all) {
        expect(node.Filter ?? "").not.toMatch(/permdock\.permitted_/u);
      }
    };
    await checkPlan("thread", [
      "permitted_connection_rows",
      "permitted_chat_thread_ids",
    ]);
    await checkPlan("array_thread", [
      "permitted_connection_rows",
      "permitted_chat_thread_ids",
    ]);
    await checkPlan("message", ["permitted_thread_rows"]);
    await checkPlan("array_message", ["permitted_array_thread_rows"]);
  });
});

describe("ORM parity for array-backed holder relations", () => {
  let lite: PGlite | undefined;

  const ormTables = {
    connection: pgTable("connection", {
      id: uuid("id"),
      organization_id: uuid("organization_id"),
      audience: text("audience"),
      blocked: boolean("blocked"),
      user_ids: uuid("user_ids").array(),
      team_ids: bigint("team_ids", { mode: "number" }).array(),
    }),
  } as const;

  const scenarios = (): OrmParityScenario<AudienceUser>[] =>
    users.map((user) => ({
      name: `${user.name} connection.audienceArray`,
      user,
      options: { relations },
      // SAFETY: audienceArray is an instance permission; OrmParityScenario erases the row type.
      permission: permissions.connection.audienceArray as Permission<
        string,
        unknown,
        "instance"
      >,
      rows: connections,
    }));

  const failures = (results: readonly OrmParityCase[]): readonly string[] =>
    results
      .filter((r) => !r.ok)
      .map(
        (r) =>
          `${r.name}: expected [${r.expected.join(",")}] got [${r.actual.join(",")}]${r.error === undefined ? "" : ` (${r.error})`}`,
      );

  beforeAll(async () => {
    lite = new PGlite();
    // PGlite has no `tester` role; strip that one grant line when loading setupSql.
    await lite.exec(
      setupSql.replace(
        "grant authenticated, anon, service_role to tester;",
        "",
      ),
    );
  });

  afterAll(async () => {
    await lite?.close();
  });

  const database = (): PGlite => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    return lite;
  };

  it("matches can() across Drizzle, Kysely and Prisma resolveRelated", async () => {
    const db = drizzle({ client: database() });
    const drizzleReport = await testOrmParity(policy, scenarios(), {
      run: async ({ where }) => {
        const found = await db
          .select({ id: ormTables.connection.id })
          .from(ormTables.connection)
          .where(
            // SAFETY: drizzleWhere compiles against a Drizzle pgTable, so it returns a Drizzle SQL expression.
            drizzleWhere(where, ormTables.connection, { relations: {} }) as SQL,
          );
        return found.map((row) => row.id);
      },
    });
    expect(failures(drizzleReport.results)).toStrictEqual([]);

    const kysely = new Kysely<{ connection: { id: string } }>({
      dialect: {
        createAdapter: () => new PostgresAdapter(),
        createDriver: () => new DummyDriver(),
        createIntrospector: (instance) => new PostgresIntrospector(instance),
        createQueryCompiler: () => new PostgresQueryCompiler(),
      },
    });
    const kyselyReport = await testOrmParity(policy, scenarios(), {
      run: async ({ where }) => {
        const compiled = kysely
          .selectFrom("connection")
          .select("id")
          .where(
            // SAFETY: kyselyWhere compiles for this db's connection table; Kysely's generic filter type is erased.
            kyselyWhere(where, "connection", { relations: {}, sql }) as never,
          )
          .compile();
        const found = await database().query<{ id: string }>(
          compiled.sql,
          // SAFETY: PGlite reads the parameters array without mutating it.
          compiled.parameters as unknown[],
        );
        return found.rows.map((row) => row.id);
      },
    });
    expect(failures(kyselyReport.results)).toStrictEqual([]);

    const prismaReport = await testOrmParity(policy, scenarios(), {
      run: async ({ where }) => {
        const resolved: WhereResult = await resolveRelated(where, {
          relations: {},
          run: async ({ sql: query, values }) =>
            (
              await database().query<Record<string, unknown>>(
                query,
                // SAFETY: PGlite reads the values array without mutating it.
                values as unknown[],
              )
            ).rows,
        });
        expect(resolved.partial).toBe(false);
        // Evaluate resolved condition against Postgres via Drizzle with no relations needed.
        // SAFETY: drizzleWhere compiles against a Drizzle pgTable, so it returns a Drizzle SQL expression.
        const found = await db
          .select({ id: ormTables.connection.id })
          .from(ormTables.connection)
          .where(drizzleWhere(resolved, ormTables.connection) as SQL);
        return found.map((row) => row.id);
      },
    });
    expect(failures(prismaReport.results)).toStrictEqual([]);
  });
});
