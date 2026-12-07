import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ownerOnly,
  publicReadTenantWrite,
  rlsPolicies,
  softDeleteTenant,
  storageTenantFolder,
  tenantMember,
  tenantRole,
} from "permdock/rls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { permissions } from "../fixtures/rls-presets/policy.ts";
import { defined } from "./support/defined.ts";
import { startPostgres } from "./support/postgres.ts";
import { jwtClaims, rlsGenerate } from "./support/rls.ts";

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  "../fixtures/rls-presets",
);

const ORG_A = "00000000-0000-4000-8000-00000000000a";
const ORG_B = "00000000-0000-4000-8000-00000000000b";
const OWNER = "00000000-0000-4000-8000-000000000001";
const VIEWER = "00000000-0000-4000-8000-000000000002";
const OUTSIDER = "00000000-0000-4000-8000-000000000003";

type Database = {
  public: {
    Tables: {
      notes: { Row: { id: string; user_id: string } };
      tags: { Row: { id: string; organization_id: string } };
      invoices: { Row: { id: string; organization_id: string } };
      pages: { Row: { id: string; organization_id: string } };
      entries: {
        Row: { id: string; organization_id: string; deleted_at: string | null };
      };
      ledgers: { Row: { id: string; organization_id: string } };
    };
  };
};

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
grant usage on schema public to authenticated, anon;
insert into auth.users values ('${OWNER}'), ('${VIEWER}'), ('${OUTSIDER}');
create table public.organization_members (
  organization_id uuid not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
insert into public.organization_members values
  ('${ORG_A}', '${OWNER}', 'owner'),
  ('${ORG_A}', '${VIEWER}', 'viewer'),
  ('${ORG_B}', '${OUTSIDER}', 'owner');
create table public.notes (id text primary key, user_id uuid not null);
create table public.tags (id text primary key, organization_id uuid not null);
create table public.invoices (id text primary key, organization_id uuid not null);
create table public.pages (id text primary key, organization_id uuid not null);
create table public.entries (
  id text primary key,
  organization_id uuid not null,
  deleted_at timestamptz
);
insert into public.notes values ('note-owner', '${OWNER}'), ('note-viewer', '${VIEWER}');
insert into public.tags values ('tag-a', '${ORG_A}'), ('tag-b', '${ORG_B}');
insert into public.invoices values ('inv-a', '${ORG_A}'), ('inv-b', '${ORG_B}');
insert into public.pages values ('page-a', '${ORG_A}'), ('page-b', '${ORG_B}');
create table public.ledgers (id text primary key, organization_id uuid not null);
create index on public.ledgers (organization_id);
insert into public.ledgers values ('ledger-a', '${ORG_A}'), ('ledger-b', '${ORG_B}');
insert into public.entries values
  ('entry-a', '${ORG_A}', null),
  ('entry-a-deleted', '${ORG_A}', now()),
  ('entry-b', '${ORG_B}', null);
create schema storage;
create table storage.objects (
  id uuid primary key default gen_random_uuid(),
  bucket_id text not null,
  name text not null
);
insert into storage.objects (bucket_id, name) values
  ('docs', '${ORG_A}/report.pdf'),
  ('files', '${ORG_A}/sheet.csv'),
  ('files', '${ORG_B}/sheet.csv'),
  ('files', 'not-a-uuid/readme.txt'),
  ('docs', '${ORG_B}/report.pdf'),
  ('docs', 'not-a-uuid/readme.txt'),
  ('other', '${ORG_A}/elsewhere.pdf');
grant usage on schema storage to authenticated, anon;
grant select, insert, update, delete on all tables in schema public to authenticated;
grant select on public.pages to anon;
grant select, insert, update, delete on storage.objects to authenticated;
`;

function presetSql(): string {
  const { invoice, document } = permissions;
  const rls = rlsPolicies<Database>({ scope: "organization" });
  const ids = rlsPolicies<Database>({
    scope: "organization",
    idSet: "id-array",
  });
  const tables = ["notes", "tags", "invoices", "pages", "entries", "ledgers"]
    .map((table) => `alter table public.${table} enable row level security;`)
    .join("\n");
  return `${tables}
alter table storage.objects enable row level security;
${rls.sql([
  ...ownerOnly(rls, "public.notes", { column: "user_id" }),
  ...tenantMember(rls, "public.tags", { column: "organization_id" }),
  ...tenantRole(rls, "public.invoices", {
    column: "organization_id",
    permissions: { select: invoice.read, update: invoice.update },
  }),
  ...publicReadTenantWrite(rls, "public.pages", {
    column: "organization_id",
    permissions: { insert: document.create },
  }),
  ...softDeleteTenant(rls, "public.entries", {
    column: "organization_id",
    permissions: {
      select: invoice.read,
      insert: invoice.create,
      update: invoice.update,
    },
  }),
  ...storageTenantFolder(rls, {
    bucket: "docs",
    permissions: { select: document.read, insert: document.create },
  }),
  ...tenantRole(ids, "public.ledgers", {
    column: "organization_id",
    permissions: { select: invoice.read },
  }),
  ...storageTenantFolder(ids, {
    bucket: "files",
    permissions: { select: document.read },
  }),
])}`;
}

describe("permdock/rls presets on Postgres", () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-rls-presets-"));
    const out = join(dir, "helpers.sql");
    const generated = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    const helpers = readFileSync(out, "utf8");
    rmSync(dir, { recursive: true, force: true });
    db = await startPostgres([SETUP, helpers, presetSql()]);
  }, 300_000);

  afterAll(async () => {
    await db?.stop();
  });

  /** The ids `sql` returns, or the SQLSTATE it failed with, for one actor. */
  async function run(
    user: string | null,
    sql: string,
  ): Promise<readonly string[] | string> {
    const target = defined(db);
    return target.as(
      user === null
        ? { role: "anon" }
        : { role: "authenticated", settings: jwtClaims(user) },
      async () => {
        try {
          await target.tester.query("savepoint attempt");
          const result = await target.tester.query<{ readonly id: string }>(
            sql,
          );
          return result.rows.map((row) => row.id).toSorted();
        } catch (error) {
          await target.tester.query("rollback to savepoint attempt");
          return error instanceof Error && "code" in error
            ? String(error.code)
            : "error";
        }
      },
    );
  }

  it("ownerOnly: the owner reads and writes their own rows, nobody else's", async () => {
    expect(await run(OWNER, "select id from public.notes")).toStrictEqual([
      "note-owner",
    ]);
    expect(
      await run(
        VIEWER,
        `insert into public.notes values ('stolen', '${OWNER}') returning id`,
      ),
    ).toBe("42501");
    expect(
      await run(
        VIEWER,
        `update public.notes set user_id = '${VIEWER}' where id = 'note-owner' returning id`,
      ),
    ).toStrictEqual([]);
  });

  it("tenantMember: a member reads the tenant's rows, an outsider does not", async () => {
    expect(await run(VIEWER, "select id from public.tags")).toStrictEqual([
      "tag-a",
    ]);
    expect(await run(OUTSIDER, "select id from public.tags")).toStrictEqual([
      "tag-b",
    ]);
    expect(await run(null, "select id from public.tags")).toBe("42501");
  });

  it("tenantRole: the role's permission decides each command", async () => {
    expect(await run(VIEWER, "select id from public.invoices")).toStrictEqual([
      "inv-a",
    ]);
    expect(
      await run(
        OWNER,
        "update public.invoices set id = id where id = 'inv-a' returning id",
      ),
    ).toStrictEqual(["inv-a"]);
    expect(
      await run(
        VIEWER,
        "update public.invoices set id = id where id = 'inv-a' returning id",
      ),
    ).toStrictEqual([]);
    expect(
      await run(
        OWNER,
        "update public.invoices set id = id where id = 'inv-b' returning id",
      ),
    ).toStrictEqual([]);
  });

  it("publicReadTenantWrite: anyone reads, only a tenant role with the permission writes", async () => {
    expect(await run(null, "select id from public.pages")).toStrictEqual([
      "page-a",
      "page-b",
    ]);
    expect(
      await run(
        OWNER,
        `insert into public.pages values ('page-new', '${ORG_A}') returning id`,
      ),
    ).toStrictEqual(["page-new"]);
    expect(
      await run(
        VIEWER,
        `insert into public.pages values ('page-new', '${ORG_A}') returning id`,
      ),
    ).toBe("42501");
    expect(
      await run(
        null,
        `insert into public.pages values ('page-new', '${ORG_A}') returning id`,
      ),
    ).toBe("42501");
  });

  it("softDeleteTenant: readers miss deleted rows, the updater soft deletes, nothing hard deletes", async () => {
    expect(await run(VIEWER, "select id from public.entries")).toStrictEqual([
      "entry-a",
    ]);
    expect(await run(OWNER, "select id from public.entries")).toStrictEqual([
      "entry-a",
      "entry-a-deleted",
    ]);
    expect(
      await run(
        OWNER,
        "update public.entries set deleted_at = now() where id = 'entry-a' returning id",
      ),
    ).toStrictEqual(["entry-a"]);
    expect(
      await run(
        OWNER,
        "delete from public.entries where id = 'entry-a' returning id",
      ),
    ).toStrictEqual([]);
    expect(
      await run(
        VIEWER,
        "update public.entries set deleted_at = now() where id = 'entry-a' returning id",
      ),
    ).toStrictEqual([]);
    expect(
      await run(
        OWNER,
        `insert into public.entries values ('entry-new', '${ORG_A}', now()) returning id`,
      ),
    ).toBe("42501");
    expect(
      await run(
        OUTSIDER,
        "update public.entries set deleted_at = now() where id = 'entry-a' returning id",
      ),
    ).toStrictEqual([]);
  });

  it("storageTenantFolder: the first path segment names the tenant, and a non-id segment matches nothing", async () => {
    expect(
      await run(
        VIEWER,
        "select name as id from storage.objects where bucket_id = 'docs'",
      ),
    ).toStrictEqual([`${ORG_A}/report.pdf`]);
    expect(
      await run(
        OUTSIDER,
        `insert into storage.objects (bucket_id, name) values ('docs', '${ORG_B}/new.pdf') returning name as id`,
      ),
    ).toStrictEqual([`${ORG_B}/new.pdf`]);
    expect(
      await run(
        OUTSIDER,
        `insert into storage.objects (bucket_id, name) values ('docs', '${ORG_A}/new.pdf') returning name as id`,
      ),
    ).toBe("42501");
    expect(
      await run(
        VIEWER,
        `insert into storage.objects (bucket_id, name) values ('docs', '${ORG_A}/new.pdf') returning name as id`,
      ),
    ).toBe("42501");
  });

  it("idSet id-array: the cast array form admits the same rows as the array form", async () => {
    expect(await run(VIEWER, "select id from public.ledgers")).toStrictEqual([
      "ledger-a",
    ]);
    expect(await run(OUTSIDER, "select id from public.ledgers")).toStrictEqual([
      "ledger-b",
    ]);
    expect(
      await run(
        VIEWER,
        "select name as id from storage.objects where bucket_id = 'files'",
      ),
    ).toStrictEqual([`${ORG_A}/sheet.csv`]);
  });
});
