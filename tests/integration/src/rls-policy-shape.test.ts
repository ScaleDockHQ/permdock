import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

/**
 * Which tenant predicate shapes Postgres can serve from the tenant index when
 * they sit in a policy. A policy qual is a security barrier qual, so Postgres
 * never pulls `col in (select helper())` up into a join: it stays a hashed
 * SubPlan filter and every unfiltered read scans the table. `col =
 * any(array(select helper()))` and `col = any((select helper_array()))` run the
 * helper once as an InitPlan and match the array in an Index Cond. Every shape
 * PermDock writes or has written is listed here, including the memo hit list
 * the row helpers reuse, the multi-key `or` and the `or` with a global grant.
 */
const HERE = dirname(fileURLToPath(import.meta.url));
const PROJECT = join(HERE, "../fixtures/policy-shape");

const TENANTS = 1000;
const ROWS = 100_000;
const id = (kind: number, n: number): string =>
  `00000000-0000-4000-${kind.toString(16).padStart(4, "0")}-${n.toString(16).padStart(12, "0")}`;
const CALLER = id(1, 1);
/** The caller is `editor` of tenant 0 and `member` of tenant 1. */
const EDITOR_TENANT = id(2, 0);
const MEMBER_TENANT = id(2, 1);
/** Probe rows of tenants 2 to 4, which a link capability reaches. */
const LINKED = [2, 3, 4].map((n) => id(3, n));
const CLAIMS = JSON.stringify({
  sub: CALLER,
  role: "authenticated",
  cap: LINKED,
});

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
grant authenticated, anon to tester;
create schema auth;
create table auth.users (id uuid primary key, raw_app_meta_data jsonb not null default '{}');
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon, supabase_auth_admin;
grant execute on all functions in schema auth to authenticated, anon, supabase_auth_admin;
grant usage on schema public to authenticated, anon;
insert into auth.users (id) values ('${CALLER}');
create table public.organization_members (
  organization_id uuid not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
create table public.doc (id uuid primary key, "orgId" uuid not null);
`;

const PROBE = `
insert into public.organization_members values
  ('${EDITOR_TENANT}', '${CALLER}', 'editor'),
  ('${MEMBER_TENANT}', '${CALLER}', 'member');
create table public.probe (
  id uuid primary key,
  organization_id uuid not null,
  owner_id uuid,
  status text not null,
  unindexed_organization_id uuid not null
);
insert into public.probe
  select ('00000000-0000-4000-0003-' || lpad(to_hex(n), 12, '0'))::uuid,
         ('00000000-0000-4000-0002-' || lpad(to_hex(n % ${String(TENANTS)}), 12, '0'))::uuid,
         case when n % 5000 = 7 then '${CALLER}'::uuid end,
         case when n % 3 = 0 then 'draft' else 'sent' end,
         ('00000000-0000-4000-0002-' || lpad(to_hex(n % ${String(TENANTS)}), 12, '0'))::uuid
  from generate_series(0, ${String(ROWS - 1)}) n;
create index probe_organization_id_idx on public.probe (organization_id);
create index probe_owner_id_idx on public.probe (owner_id);
alter table public.probe enable row level security;
grant select on public.probe to authenticated;
-- Stands in for permdock_capability_ids: the same signature and volatility,
-- reading the ids from a plain claim instead of a signed capability.
create function public.probe_capability_ids(p_resource text, p_role text, p_permission text)
returns setof text language sql stable set search_path = '' as $$
  select jsonb_array_elements_text(nullif(current_setting('request.jwt.claims', true), '')::jsonb -> 'cap')
$$;
grant execute on function public.probe_capability_ids(text, text, text) to authenticated;
`;

type PlanNode = {
  readonly "Node Type": string;
  readonly "Relation Name"?: string;
  readonly "Index Cond"?: string;
  readonly "Recheck Cond"?: string;
  readonly Filter?: string;
  readonly "Subplan Name"?: string;
  readonly "Parent Relationship"?: string;
  readonly "Shared Hit Blocks"?: number;
  readonly "Shared Read Blocks"?: number;
  readonly Plans?: readonly PlanNode[];
};
type Explained = { readonly Plan: PlanNode; readonly "Execution Time": number };

function nodes(plan: PlanNode): readonly PlanNode[] {
  return [plan, ...(plan.Plans ?? []).flatMap(nodes)];
}

/** Whether an index condition on `column` comes from the policy. */
function indexCondOn(plan: PlanNode, column: string): boolean {
  return nodes(plan).some(
    (node) => node["Index Cond"]?.includes(column) === true,
  );
}

function buffers(plan: PlanNode): number {
  return (plan["Shared Hit Blocks"] ?? 0) + (plan["Shared Read Blocks"] ?? 0);
}

/**
 * The memo hit list `permdock generate` writes into a row helper, read from the
 * generated SQL and moved onto the probe's tenant column. Inside the helper it
 * tests one candidate row; here it is a policy qual, the place a project that
 * copies it would put it.
 */
function memoHitList(sql: string): string {
  const match =
    /"orgId" in \((select e from \(select [\s\S]*?\) m, lateral unnest\([\s\S]*?\) s\(e\))\)/u.exec(
      sql,
    );
  if (match?.[1] === undefined) {
    throw new Error("PermDock test: no memo hit list in the generated SQL");
  }
  return match[1].replaceAll(
    "permdock_hoisted.h1",
    `(select "permdock".permdock_user_id())`,
  );
}

type Shape = {
  /** `slow`: a hashed SubPlan filter. `fast`: the tenant index serves it. */
  readonly expect: "slow" | "fast";
  readonly using: string;
};

describe("tenant policy shapes and the tenant index", () => {
  let db: Postgres | undefined;
  let memo = "";

  const pg = (): Postgres => {
    if (db === undefined) {
      throw new Error("PermDock test: Postgres is not running");
    }
    return db;
  };

  beforeAll(async () => {
    db = await startPostgres([SETUP]);
    const dir = mkdtempSync(join(tmpdir(), "permdock-shape-"));
    try {
      const out = join(dir, "rls.sql");
      const result = await rlsGenerate(["--target", "sql", "--out", out], {
        cwd: PROJECT,
      });
      if (result.code !== 0) {
        throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
      }
      const sql = readFileSync(out, "utf8");
      memo = memoHitList(sql);
      await db.admin.query(sql);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    await db.admin.query(PROBE);
    await db.admin.query("vacuum analyze public.probe");
  }, 180_000);

  afterAll(async () => {
    await db?.stop();
  });

  const ids = (key: string): string =>
    `select "permdock".permitted_tenant_ids('${key}')`;
  const array = (key: string): string =>
    // Without the cast `any((select …))` is the subquery form of `any` and
    // compares the column with a whole array: uuid = uuid[] does not exist.
    `(select "permdock".permitted_tenant_id_array('${key}'))::uuid[]`;
  const byPermission = `select "permdock".permitted_tenant_ids_by_permission('doc.read')`;
  const member = `select "permdock".member_tenant_ids()`;
  const capability = `public.probe_capability_ids('doc', 'guest', 'doc.read')`;

  const SHAPES: Readonly<Record<string, Shape>> = {
    inIds: { expect: "slow", using: `organization_id in (${ids("doc.read")})` },
    anyArrayIds: {
      expect: "fast",
      using: `organization_id = any(array(${ids("doc.read")}))`,
    },
    anyIdArray: {
      expect: "fast",
      using: `organization_id = any(${array("doc.read")})`,
    },
    inByPermission: {
      expect: "slow",
      using: `organization_id in (${byPermission})`,
    },
    anyArrayByPermission: {
      expect: "fast",
      using: `organization_id = any(array(${byPermission}))`,
    },
    inMember: { expect: "slow", using: `organization_id in (${member})` },
    anyArrayMember: {
      expect: "fast",
      using: `organization_id = any(array(${member}))`,
    },
    inMemo: { expect: "slow", using: "" },
    anyArrayMemo: { expect: "fast", using: "" },
    inTwoKeys: {
      expect: "slow",
      using: `organization_id in (${ids("doc.update")}) or (organization_id in (${ids("doc.read")}) and status = 'draft')`,
    },
    anyArrayTwoKeys: {
      expect: "fast",
      using: `organization_id = any(array(${ids("doc.update")})) or (organization_id = any(array(${ids("doc.read")})) and status = 'draft')`,
    },
    inOrOwner: {
      expect: "slow",
      using: `owner_id = (select auth.uid()) or organization_id in (${ids("doc.read")})`,
    },
    anyArrayOrOwner: {
      expect: "fast",
      using: `owner_id = (select auth.uid()) or organization_id = any(array(${ids("doc.read")}))`,
    },
    // The array form needs the index: on a column no index leads, the array
    // is a filter that Postgres scans for every row.
    anyArrayIdsUnindexed: {
      expect: "slow",
      using: `unindexed_organization_id = any(array(${ids("doc.read")}))`,
    },
    // A global grant or-ed with the tenant arm: neither form can lead with the
    // index, because the global arm is not a condition on an indexed column.
    inOrGlobal: {
      expect: "slow",
      using: `(select "permdock".permdock_has('doc.read')) or organization_id in (${ids("doc.read")})`,
    },
    anyArrayOrGlobal: {
      expect: "slow",
      using: `(select "permdock".permdock_has('doc.read')) or organization_id = any(array(${ids("doc.read")}))`,
    },
    // A link capability branch or-ed with the tenant arm, as a table with
    // both a member and an anon grant gets it. Comparing the id as text keeps
    // the id index out, so only the typed array lets both arms lead with an
    // index (a BitmapOr).
    inOrCapability: {
      expect: "slow",
      using: `organization_id = any(array(${ids("doc.read")})) or id::text in (select ${capability})`,
    },
    anyArrayOrCapabilityText: {
      expect: "slow",
      using: `organization_id = any(array(${ids("doc.read")})) or id::text = any(array(select ${capability}))`,
    },
    anyArrayOrCapability: {
      expect: "fast",
      using: `organization_id = any(array(${ids("doc.read")})) or id = any(array(select c.id::uuid from ${capability} as c(id)))`,
    },
  };

  const shapeOf = (name: string): Shape => {
    const shape = SHAPES[name];
    if (shape === undefined) {
      throw new Error(`PermDock test: no shape ${name}`);
    }
    if (name === "inMemo") {
      return { ...shape, using: `organization_id in (${memo})` };
    }
    if (name === "anyArrayMemo") {
      return { ...shape, using: `organization_id = any(array(${memo}))` };
    }
    return shape;
  };

  /** Puts `using` on the probe and explains `sql` as the caller. */
  async function explainAs(
    using: string,
    sql: string,
    settings: readonly string[] = [],
  ): Promise<{ readonly plan: Explained; readonly count: number }> {
    await pg().admin.query(`drop policy if exists shape on public.probe`);
    await pg().admin.query(
      `create policy shape on public.probe for select to authenticated using (${using})`,
    );
    let plan: Explained | undefined;
    let count = 0;
    await pg().as(
      { role: "authenticated", settings: { "request.jwt.claims": CLAIMS } },
      async () => {
        for (const setting of settings) {
          await pg().tester.query(setting);
        }
        const counted = await pg().tester.query<{ count: string }>(
          `select count(*)::text as count from public.probe`,
        );
        count = Number(counted.rows[0]?.count ?? -1);
        // Warm the helpers and the cache, then keep the second plan.
        await pg().tester.query(`explain (analyze) ${sql}`);
        const result = await pg().tester.query<{
          "QUERY PLAN": readonly Explained[];
        }>(`explain (analyze, buffers, format json) ${sql}`);
        plan = result.rows[0]?.["QUERY PLAN"][0];
      },
    );
    if (plan === undefined) {
      throw new Error("PermDock test: explain returned no plan");
    }
    return { plan, count };
  }

  it.each(Object.keys(SHAPES))(
    "%s plans as its expected shape on an unfiltered read",
    async (name) => {
      const shape = shapeOf(name);
      // With sequential scans off, a plan that still has no index condition
      // on the tenant column cannot get one from the policy.
      const { plan } = await explainAs(
        shape.using,
        "select count(*) from public.probe",
        ["set local enable_seqscan = off"],
      );
      expect(indexCondOn(plan.Plan, "organization_id")).toBe(
        shape.expect === "fast",
      );
    },
  );

  it.each([
    ["inIds", "anyArrayIds"],
    ["inIds", "anyIdArray"],
    ["inByPermission", "anyArrayByPermission"],
    ["inMember", "anyArrayMember"],
    ["inMemo", "anyArrayMemo"],
    ["inTwoKeys", "anyArrayTwoKeys"],
    ["inOrOwner", "anyArrayOrOwner"],
    ["inOrGlobal", "anyArrayOrGlobal"],
    ["inOrCapability", "anyArrayOrCapabilityText"],
    ["inOrCapability", "anyArrayOrCapability"],
  ])(
    "%s and %s show the same rows and the fast one reads fewer pages",
    async (slow, fast) => {
      const sql = "select count(*) from public.probe";
      const before = await explainAs(shapeOf(slow).using, sql);
      const after = await explainAs(shapeOf(fast).using, sql);
      expect(after.count).toBe(before.count);
      expect(after.count).toBeGreaterThan(0);
      process.stderr.write(
        `SHAPE ${slow} ${before.plan["Execution Time"].toFixed(2)} ms ${String(buffers(before.plan.Plan))} buffers; ${fast} ${after.plan["Execution Time"].toFixed(2)} ms ${String(buffers(after.plan.Plan))} buffers\n`,
      );
      if (shapeOf(fast).expect === "fast") {
        expect(buffers(after.plan.Plan)).toBeLessThan(
          buffers(before.plan.Plan),
        );
      }
    },
  );

  it("gives a filtered read the same plan in both forms", async () => {
    const sql = `select count(*) from public.probe where organization_id = '${EDITOR_TENANT}'`;
    const slow = await explainAs(shapeOf("inIds").using, sql);
    const fast = await explainAs(shapeOf("anyArrayIds").using, sql);
    expect(indexCondOn(slow.plan.Plan, "organization_id")).toBe(true);
    expect(indexCondOn(fast.plan.Plan, "organization_id")).toBe(true);
  });
});
