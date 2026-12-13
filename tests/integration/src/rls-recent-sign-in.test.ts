import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/recent-sign-in");

const OWNER = "00000000-0000-4000-8000-0000000000d1";
const MEMBER = "00000000-0000-4000-8000-0000000000d2";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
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
insert into auth.users (id) values ('${OWNER}'), ('${MEMBER}');
create table public.organization_members (
  organization_id text not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
insert into public.organization_members values
  ('acme', '${OWNER}', 'owner'),
  ('acme', '${MEMBER}', 'member');
`;

const now = (): number => Math.floor(Date.now() / 1000);

const session = (
  sub: string,
  signedInSecondsAgo: number | undefined,
  extra: Readonly<Record<string, unknown>> = {},
): Readonly<Record<string, unknown>> => ({
  sub,
  role: "authenticated",
  session_id: "s1",
  aal: "aal1",
  ...(signedInSecondsAgo === undefined
    ? {}
    : { amr: [{ method: "password", timestamp: now() - signedInSecondsAgo }] }),
  ...extra,
});

describe("assurance grants in the SQL helpers by permission key", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-recent-sign-in-"));
  let lite: PGlite | undefined;
  let sql = "";

  beforeAll(async () => {
    const out = join(dir, "rls.sql");
    const generated = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    sql = readFileSync(out, "utf8");
    lite = new PGlite();
    await lite.exec(SETUP);
    await lite.exec(sql);
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  const as = async <T>(
    claims: Readonly<Record<string, unknown>>,
    query: string,
    params: readonly unknown[] = [],
  ): Promise<T | undefined> => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    await lite.exec("begin");
    try {
      await lite.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify(claims),
      ]);
      const result = await lite.query<{ readonly v: T }>(query, [...params]);
      return result.rows[0]?.v;
    } finally {
      await lite.exec("rollback");
    }
  };

  const ids = async (
    claims: Readonly<Record<string, unknown>>,
    key: string,
  ): Promise<unknown> =>
    as(
      claims,
      "select array(select permdock.permitted_tenant_ids_by_permission($1)) as v",
      [key],
    );

  it("lists the assured key with its requirement and emits the helper first", () => {
    expect(sql).toContain(
      "('organization.transferOwnership', 'tenant', 'allow', 'organization.transferOwnership', true, true, null::text[], null::text[], 600)",
    );
    const helper = sql.indexOf('function "permdock".permdock_assurance_met(');
    expect(helper).toBeGreaterThan(-1);
    expect(helper).toBeLessThan(sql.indexOf('view "permdock".permission_keys'));
  });

  it("grants the permission to an owner who signed in within maxAge", async () => {
    expect(
      await ids(session(OWNER, 60), "organization.transferOwnership"),
    ).toStrictEqual(["acme"]);
    expect(
      await as(
        session(OWNER, 60),
        "select array(select permdock.permitted_tenant_permission_keys('acme')) as v",
      ),
    ).toContain("organization.transferOwnership");
  });

  it("refuses an older sign-in, a token without amr timestamps and a member", async () => {
    expect(
      await ids(session(OWNER, 3600), "organization.transferOwnership"),
    ).toStrictEqual([]);
    expect(
      await ids(session(OWNER, undefined), "organization.transferOwnership"),
    ).toStrictEqual([]);
    expect(
      await ids(
        session(OWNER, undefined, { amr: ["pwd"] }),
        "organization.transferOwnership",
      ),
    ).toStrictEqual([]);
    expect(
      await ids(session(MEMBER, 60), "organization.transferOwnership"),
    ).toStrictEqual([]);
    expect(
      await as(
        session(OWNER, 3600),
        "select array(select permdock.permitted_tenant_permission_keys('acme')) as v",
      ),
    ).not.toContain("organization.transferOwnership");
  });

  it("checks the assurance in the conditioned overload too", async () => {
    expect(
      await as(
        session(OWNER, 3600),
        "select array(select permdock.permitted_tenant_ids_by_permission($1, true)) as v",
        ["organization.transferOwnership"],
      ),
    ).toStrictEqual([]);
    expect(
      await as(
        session(OWNER, 60),
        "select array(select permdock.permitted_tenant_ids_by_permission($1, true)) as v",
        ["organization.transferOwnership"],
      ),
    ).toStrictEqual(["acme"]);
  });

  it("merges several assurance grantees on one grant", async () => {
    expect(await ids(session(OWNER, 60), "organization.delete")).toStrictEqual(
      [],
    );
    expect(
      await ids(session(OWNER, 60, { aal: "aal2" }), "organization.delete"),
    ).toStrictEqual(["acme"]);
  });

  it("never answers the assured key for another user", async () => {
    expect(
      await as(
        { role: "service_role" },
        "select array(select permdock.permitted_tenant_ids_by_permission_for($1::uuid, $2)) as v",
        [OWNER, "organization.transferOwnership"],
      ),
    ).toStrictEqual([]);
    expect(
      await as(
        { role: "service_role" },
        "select array(select permdock.permitted_tenant_ids_by_permission_for($1::uuid, $2)) as v",
        [OWNER, "organization.read"],
      ),
    ).toStrictEqual(["acme"]);
  });

  it("leaves the unconditional grants alone", async () => {
    expect(
      await ids(session(OWNER, undefined), "organization.update"),
    ).toStrictEqual(["acme"]);
    expect(
      await ids(session(MEMBER, undefined), "organization.read"),
    ).toStrictEqual(["acme"]);
  });
});
