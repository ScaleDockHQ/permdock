import type { CustomRole } from "permdock";

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client, DatabaseError } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { runPipingDbUrl } from "./db-url.ts";
import { databaseUri, startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/rls-qualified");

const HORSES = "00000000-0000-4000-8000-0000000001a1";
const MIXED = "00000000-0000-4000-8000-0000000001a2";
const TYPO = "00000000-0000-4000-8000-0000000001a3";
const GLOBEX = "00000000-0000-4000-8000-0000000001a4";
const ADMIN = "00000000-0000-4000-8000-0000000001a5";
const LIMITED = "00000000-0000-4000-8000-0000000001a6";

// The tenant-defined object types: what the app's QualifierSource reads.
const TYPES = { item: { acme: ["horse", "wedding"], globex: ["cow"] } };

const CUSTOM_ROLES: readonly CustomRole[] = [
  {
    tenant: "acme",
    name: "horse-reader",
    grants: [{ permission: "item.read", qualifier: "horse" }],
  },
  {
    tenant: "acme",
    name: "mixed",
    grants: [
      { permission: "item.read", qualifier: "horse" },
      { permission: "item.read", qualifier: "wedding" },
      { permission: "item.update", qualifier: "wedding" },
    ],
  },
  {
    tenant: "acme",
    name: "typo",
    grants: [{ permission: "item.read", qualifier: "hrose" }],
  },
  // "horse" is not a type in globex: the grant reaches nothing there.
  {
    tenant: "globex",
    name: "horse-reader",
    grants: [{ permission: "item.read", qualifier: "horse" }],
  },
];

type Subject = {
  readonly id: string;
  readonly tenant: string;
  readonly memberships: readonly {
    readonly scope: string;
    readonly id: string;
    readonly roles: readonly string[];
  }[];
};

const member = (id: string, tenant: string, role: string): Subject => ({
  id,
  tenant,
  memberships: [{ scope: "tenant", id: tenant, roles: [role] }],
});

const SUBJECTS: Readonly<Record<string, Subject>> = {
  horses: member(HORSES, "acme", "horse-reader"),
  mixed: member(MIXED, "acme", "mixed"),
  typo: member(TYPO, "acme", "typo"),
  globex: member(GLOBEX, "globex", "horse-reader"),
  admin: member(ADMIN, "acme", "admin"),
};

const ROWS = [
  { id: "i-horse", orgId: "acme", objectType: "horse", locked: false },
  { id: "i-wedding", orgId: "acme", objectType: "wedding", locked: false },
  { id: "i-locked", orgId: "acme", objectType: "wedding", locked: true },
  { id: "i-cow", orgId: "acme", objectType: "cow", locked: false },
  { id: "i-globex-horse", orgId: "globex", objectType: "horse", locked: false },
] as const;

// Spot checks that pin the matrix to intent, so a database that denies (or
// grants) everything cannot pass by agreeing with decide.
const EXPECTED: Readonly<Record<string, "granted" | "denied">> = {
  "horses item.read i-horse": "granted",
  "horses item.read i-wedding": "denied",
  "horses item.read i-cow": "denied",
  "horses item.read i-globex-horse": "denied",
  "horses item.update i-horse": "denied",
  "mixed item.read i-wedding": "granted",
  "mixed item.update i-wedding": "granted",
  "mixed item.update i-horse": "denied",
  "typo item.read i-horse": "denied",
  "globex item.read i-globex-horse": "denied",
  "admin item.read i-cow": "granted",
};

function fixtures() {
  return Object.entries(SUBJECTS).flatMap(([name, subject]) =>
    ROWS.flatMap((row) =>
      ["read", "update"].map((action) => {
        const label = `${name} item.${action} ${row.id}`;
        return {
          subject,
          row,
          action: `item.${action}`,
          ...(EXPECTED[label] === undefined
            ? {}
            : { expected: EXPECTED[label] }),
        };
      }),
    ),
  );
}

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated, anon to tester;
create schema auth;
create table auth.users (id uuid primary key);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
grant usage on schema public to authenticated, anon, tester;
insert into auth.users (id) values
  ('${HORSES}'), ('${MIXED}'), ('${TYPO}'), ('${GLOBEX}'), ('${ADMIN}'), ('${LIMITED}');
create table public.organization_members (
  organization_id text not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
insert into public.organization_members values
  ('acme', '${HORSES}', 'horse-reader'),
  ('acme', '${MIXED}', 'mixed'),
  ('acme', '${TYPO}', 'typo'),
  ('globex', '${GLOBEX}', 'horse-reader'),
  ('acme', '${ADMIN}', 'admin'),
  ('acme', '${LIMITED}', 'horse-reader');
create table public.object_types (org_id text not null, key text not null, primary key (org_id, key));
insert into public.object_types values ('acme', 'horse'), ('acme', 'wedding'), ('globex', 'cow');
create table public.item (
  id text primary key,
  "orgId" text not null,
  "objectType" text not null,
  locked boolean not null default false
);
create index item_org_type_idx on public.item ("orgId", "objectType");
insert into public.item values
${ROWS.map((row) => `  ('${row.id}', '${row.orgId}', '${row.objectType}', ${String(row.locked)})`).join(",\n")};
grant select, update on public.item to authenticated;
`;

describe("qualified custom-role grants in generated RLS", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-qualifiers-"));
  const fixturesPath = join(dir, "rls.fixtures.json");
  let db: Postgres | undefined;
  let sql = "";

  beforeAll(async () => {
    writeFileSync(
      fixturesPath,
      `${JSON.stringify({ fixtures: fixtures(), customRoles: CUSTOM_ROLES, qualifiers: TYPES }, null, 2)}\n`,
    );
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}`);
    }
    sql = readFileSync(out, "utf8");
    db = await startPostgres([SETUP, sql]);
  }, 240_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  const session = async <T>(
    run: (client: Client) => Promise<T>,
  ): Promise<T> => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const client = new Client({ connectionString: databaseUri(db.uri) });
    await client.connect();
    try {
      await client.query("begin");
      return await run(client);
    } finally {
      await client.query("rollback");
      await client.end();
    }
  };

  const signIn = async (client: Client, sub: string): Promise<void> => {
    await client.query("set local role authenticated");
    await client.query(`select set_config('request.jwt.claims', $1, true)`, [
      JSON.stringify({ sub, role: "authenticated" }),
    ]);
  };

  const seed = async (client: Client): Promise<void> => {
    for (const role of CUSTOM_ROLES) {
      for (const grant of role.grants ?? []) {
        await client.query(
          `insert into permdock.custom_role_permissions (tenant_id, scope, role, permission, effect, qualifier) values ($1, 'tenant', $2, $3, 'allow', $4)`,
          [role.tenant, role.name, grant.permission, grant.qualifier],
        );
      }
    }
  };

  it("compiles a qualified entry to <grant key>@<value> and stores it in its own column", () => {
    expect(sql).toContain(
      "add column if not exists qualifier text check (qualifier ~",
    );
    expect(sql).toContain(
      'create or replace function "permdock".permitted_item_qualifiers(p_grant text)',
    );
    expect(sql).not.toMatch(/service_role/iu);
  });

  it("rls verify: the database agrees with decide for every subject, row and action", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const result = await runPipingDbUrl(
      [
        "rls",
        "verify",
        "--db-url",
        databaseUri(db.uri),
        "--fixtures",
        fixturesPath,
      ],
      { cwd: FIXTURE },
    );
    expect(result.stdout).toContain(
      `verified ${String(fixtures().length)} fixture(s) in-process and against the database`,
    );
    expect(result.code).toBe(0);
  });

  it("a horse reader reads horse records only, through an index-backed InitPlan", async () => {
    await session(async (client) => {
      await seed(client);
      await signIn(client, HORSES);
      const read = await client.query<{ id: string }>(
        "select id from public.item order by id",
      );
      expect(read.rows.map((row) => row.id)).toStrictEqual(["i-horse"]);
      await client.query("set local enable_seqscan = off");
      const plan = await client.query<{ "QUERY PLAN": string }>(
        "explain (costs off) select id from public.item",
      );
      const text = plan.rows.map((row) => row["QUERY PLAN"]).join("\n");
      expect(text).toContain("InitPlan");
      expect(text).toContain("item_org_type_idx");
    });
  });

  it("an unknown or another tenant's value reaches nothing, and a deleted type stops reaching", async () => {
    await session(async (client) => {
      await seed(client);
      await signIn(client, TYPO);
      expect((await client.query("select id from public.item")).rowCount).toBe(
        0,
      );
      await client.query("reset role");
      await signIn(client, GLOBEX);
      expect((await client.query("select id from public.item")).rowCount).toBe(
        0,
      );
      await client.query("reset role");
      await client.query(
        "delete from public.object_types where org_id = 'acme' and key = 'horse'",
      );
      await signIn(client, HORSES);
      expect((await client.query("select id from public.item")).rowCount).toBe(
        0,
      );
    });
  });

  it("permdock_replace_custom_role_grants stores a qualified entry and refuses an unknown value", async () => {
    const save = (allow: readonly string[]) =>
      session(async (client) => {
        await signIn(client, ADMIN);
        try {
          await client.query(
            `select permdock.permdock_replace_custom_role_grants('acme', 'tenant', null, 'wedding-reader', $1::text[], '{}', '{}')`,
            [allow],
          );
          await client.query("reset role");
          const stored = await client.query<{ entry: string }>(
            `select permission || coalesce('@' || qualifier, '') as entry from permdock.custom_role_permissions where role = 'wedding-reader'`,
          );
          return stored.rows.map((row) => row.entry);
        } catch (error) {
          return error instanceof DatabaseError ? (error.hint ?? "") : "";
        }
      });
    expect(await save(["item.read@wedding"])).toStrictEqual([
      "item.read@wedding",
    ]);
    expect(await save(["item.read@cow"])).toBe("unknown-qualifier");
    expect(await save(["item.read@a b"])).toBe("unknown-qualifier");
  });

  it("a member holding a qualified grant only cannot hand out the permission", async () => {
    const hint = await session(async (client) => {
      await seed(client);
      await signIn(client, LIMITED);
      try {
        await client.query(
          `select permdock.permdock_replace_custom_role_grants('acme', 'tenant', null, 'wedding-reader', array['item.read@wedding'], '{}', '{}')`,
        );
        return "ok";
      } catch (error) {
        return error instanceof DatabaseError ? (error.hint ?? "") : "";
      }
    });
    expect(hint).toBe("not-assignable-by");
  });
});
