import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "../src/support/postgres.ts";

import { defined } from "../src/support/defined.ts";
import { startPostgres } from "../src/support/postgres.ts";
import { rlsGenerate } from "../src/support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/nested-reach");

const BILLS = 20_000;
const CUSTOMERS = 2_000;
const SITES = 200;
const BRANCHES = 20;

const ROLES = `
create role authenticated nologin;
create role anon nologin;
grant authenticated, anon to tester;
`;

type PlanNode = {
  readonly "Node Type": string;
  readonly "Actual Loops"?: number;
  readonly "Function Name"?: string;
  readonly Output?: readonly string[];
  readonly "Subplan Name"?: string;
  readonly "Parent Relationship"?: string;
  readonly Plans?: readonly PlanNode[];
};

type Explain = { readonly Plan: PlanNode };

function nodes(plan: PlanNode): readonly PlanNode[] {
  return [plan, ...(plan.Plans ?? []).flatMap(nodes)];
}

function callsHelper(node: PlanNode, helper: string): boolean {
  return (
    node["Function Name"] === helper ||
    (node.Output ?? []).some((item) => item.includes(`${helper}(`))
  );
}

/**
 * The two-hop `via` of the nested-reach fixture at scale: the chain of
 * `permitted_<parent>_ids` helpers runs once per statement, as an InitPlan,
 * whatever the number of bills.
 */
describe("a two-hop via runs its helper chain once per statement", () => {
  let db: Postgres | undefined;
  let plan: PlanNode | undefined;
  let visible = 0;

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-via-hops-"));
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(
      ["--target", "sql", "--dialect", "guc", "--out", out],
      { cwd: FIXTURE },
    );
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
    }
    const generated = readFileSync(out, "utf8");
    rmSync(dir, { recursive: true, force: true });
    db = await startPostgres([
      ROLES,
      readFileSync(join(FIXTURE, "schema.sql"), "utf8"),
      generated,
    ]);
    await db.admin.query(`
      delete from bills; delete from customers; delete from sites;
      insert into sites select 's' || n, 'T', 'b' || (n % ${BRANCHES})
        from generate_series(1, ${SITES}) n;
      insert into customers select 'c' || n, 'T', 's' || (1 + n % ${SITES})
        from generate_series(1, ${CUSTOMERS}) n;
      insert into bills select 'bill-' || n, 'c' || (1 + n % ${CUSTOMERS})
        from generate_series(1, ${BILLS}) n;
      analyze;
    `);
    const pg = db;
    await pg.as(
      {
        role: "authenticated",
        settings: { "app.user_id": "u-mgr", "app.tenant_id": "T" },
      },
      async () => {
        visible = (await pg.tester.query("select id from bills")).rowCount ?? 0;
        const explained = await pg.tester.query<{ "QUERY PLAN": Explain[] }>(
          "explain (analyze, verbose, format json) select id from bills",
        );
        plan = explained.rows[0]?.["QUERY PLAN"][0]?.Plan;
      },
    );
  }, 300_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("reads the bills of one branch", () => {
    // Branch b1 holds the sites whose number is 1 mod 20 of 200, their customers and bills.
    expect(visible).toBeGreaterThan(0);
    expect(visible).toBeLessThan(BILLS);
  });

  it("calls the first parent's helper once, as an InitPlan", () => {
    const all = nodes(defined(plan));
    expect(
      all.some((node) => node["Subplan Name"]?.startsWith("InitPlan") === true),
    ).toBe(true);
    const calls = all.filter((node) =>
      callsHelper(node, "permitted_customer_ids"),
    );
    expect(calls.length).toBeGreaterThan(0);
    for (const node of calls) {
      expect(node["Actual Loops"]).toBe(1);
    }
  });
});
