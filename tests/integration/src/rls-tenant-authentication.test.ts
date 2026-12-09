import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { defined } from "./support/defined.ts";
import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate, visibleIds } from "./support/rls.ts";

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  "../fixtures/tenant-authentication",
);

const USER = "00000000-0000-0000-0000-00000000000a";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role service_role nologin;
create role supabase_auth_admin nologin;
grant authenticated to tester;
create schema auth;
create table auth.users (id uuid primary key, raw_app_meta_data jsonb not null default '{}');
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
grant usage on schema public to authenticated, anon;
create table org_members (org_id text not null, user_id uuid not null, role text not null);
create table doc (id text primary key, org_id text not null);
create table org_authentication (org_id text primary key, aal text, amr text[], max_age integer, sso_issuers text[]);
insert into org_members values ('o1', '${USER}', 'member'), ('o2', '${USER}', 'member');
insert into doc values ('d1', 'o1'), ('d2', 'o2');
insert into org_authentication values ('o1', 'aal2', null, null, null);
`;

describe("rls.tenantAuthentication", () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-tenant-auth-"));
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(
      ["--target", "sql", "--dialect", "supabase", "--out", out],
      { cwd: FIXTURE },
    );
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
    }
    const sql = readFileSync(out, "utf8");
    rmSync(dir, { recursive: true, force: true });
    db = await startPostgres([SETUP, sql]);
    await defined(db).admin.query(
      "grant select on doc, org_members to authenticated",
    );
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  const rows = (claims: Readonly<Record<string, unknown>>) =>
    visibleIds(
      defined(db),
      {
        role: "authenticated",
        settings: {
          "request.jwt.claims": JSON.stringify({
            sub: USER,
            role: "authenticated",
            ...claims,
          }),
        },
      },
      "select id from doc order by id",
    );

  it("hides the organization's rows from a member at aal1", async () => {
    expect(await rows({ aal: "aal1" })).toStrictEqual(["d2"]);
  });

  it("shows them again at aal2", async () => {
    expect(
      await rows({ aal: "aal2", amr: [{ method: "totp", timestamp: 1 }] }),
    ).toStrictEqual(["d1", "d2"]);
  });
});
