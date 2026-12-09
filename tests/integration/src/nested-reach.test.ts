import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { runPipingDbUrl } from "./db-url.ts";
import { defined } from "./support/defined.ts";
import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  "../fixtures/nested-reach",
);

const ROLES = `
create role authenticated nologin;
create role anon nologin;
grant authenticated, anon to tester;
`;

/**
 * An entity-only accountant and a branch manager against one database: the
 * accountant reads the invoices of one legal entity, and the manager reads the
 * bills of the customers of their branch through two parents.
 */
describe("nested scopes: legal entities and a two-hop via", () => {
  let db: Postgres | undefined;
  let sql = "";

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-nested-reach-"));
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(
      ["--target", "sql", "--dialect", "guc", "--out", out],
      { cwd: FIXTURE },
    );
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
    }
    sql = readFileSync(out, "utf8");
    rmSync(dir, { recursive: true, force: true });
    db = await startPostgres([
      ROLES,
      readFileSync(join(FIXTURE, "schema.sql"), "utf8"),
      sql,
    ]);
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  async function visible(
    user: string,
    table: "invoices" | "bills",
  ): Promise<readonly string[]> {
    const pg = defined(db);
    return pg.as(
      {
        role: "authenticated",
        settings: { "app.user_id": user, "app.tenant_id": "T" },
      },
      async () =>
        (
          await pg.tester.query<{ readonly id: string }>(
            `select id from ${table} order by id`,
          )
        ).rows.map((row) => row.id),
    );
  }

  it("chains one helper per parent, the last hop first", () => {
    const site = sql.indexOf('function "permdock".permitted_site_ids');
    const customer = sql.indexOf('function "permdock".permitted_customer_ids');
    expect(site).toBeGreaterThan(-1);
    expect(customer).toBeGreaterThan(site);
    expect(sql).toMatch(
      /"customer_id" = any\(array\(select "?permdock"?\.permitted_customer_ids\('bill\.read'\)\)\)/u,
    );
  });

  it("shows an entity-only member the invoices of their entity", async () => {
    expect(await visible("u-acct", "invoices")).toStrictEqual(["i1", "i3"]);
  });

  it("shows an organization admin the invoices of every entity", async () => {
    expect(await visible("u-admin", "invoices")).toStrictEqual([
      "i1",
      "i2",
      "i3",
    ]);
  });

  it("shows a branch manager the bills of customers of their branch", async () => {
    expect(await visible("u-mgr", "bills")).toStrictEqual(["bill-1", "bill-3"]);
  });

  it("shows nobody else a bill or an invoice", async () => {
    expect(await visible("u-acct", "bills")).toStrictEqual([]);
    expect(await visible("u-mgr", "invoices")).toStrictEqual([]);
    expect(await visible("u-admin", "bills")).toStrictEqual([]);
  });

  it("agrees with the policy on every fixture", async () => {
    const result = await runPipingDbUrl(
      ["rls", "verify", "--db-url", defined(db).uri],
      { cwd: FIXTURE },
    );
    expect(result.stdout).toContain(
      "verified 12 fixture(s) in-process and against the database",
    );
    expect(result.code).toBe(0);
  });
});
