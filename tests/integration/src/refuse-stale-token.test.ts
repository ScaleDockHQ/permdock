import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { hookGenerate, rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/stale-tokens");
const WITHOUT = join(HERE, "../fixtures/assignments-provider");

const USER = "00000000-0000-4000-8000-0000000000f2";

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
insert into auth.users (id) values ('${USER}');
create table public.organization_members (
  organization_id text not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
insert into public.organization_members values ('acme', '${USER}', 'admin');
create table public.invitations (organization_id text, email text not null, role text not null);
create table public.job (id text primary key, "orgId" text not null);
`;

async function generate(dir: string, cwd: string): Promise<string> {
  const rls = join(dir, "rls.sql");
  const ran = await rlsGenerate(["--target", "sql", "--out", rls], { cwd });
  if (ran.code !== 0) {
    throw new Error(`rls generate: ${ran.stdout}${ran.stderr}`);
  }
  const hook = join(dir, "hook.sql");
  const hooked = await hookGenerate(["--out", hook], { cwd });
  if (hooked.code !== 0) {
    throw new Error(`hook generate: ${hooked.stdout}${hooked.stderr}`);
  }
  return `${readFileSync(rls, "utf8")}\n${readFileSync(hook, "utf8")}`;
}

describe("supabase.hook.staleTokens: 'refuse'", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-stale-tokens-"));
  let lite: PGlite | undefined;
  let without = "";

  beforeAll(async () => {
    const sql = await generate(join(dir, "on"), FIXTURE);
    without = await generate(join(dir, "off"), WITHOUT);
    lite = new PGlite();
    await lite.exec(SETUP);
    await lite.exec(sql);
    await lite.exec(
      `insert into permdock.permdock_authz_version (user_id, version) values ('${USER}', 4)`,
    );
    await lite.exec(
      "insert into permdock.custom_role_version (tenant_id, version) values ('acme', 2)",
    );
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  /** The SQLSTATE `refuse_stale_token()` raises for `claims`, or `ok`. */
  const check = async (
    claims: Readonly<Record<string, unknown>> | undefined,
    role = "authenticated",
  ): Promise<string> => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    const db = lite;
    await db.exec("begin");
    try {
      await db.query("select set_config('request.jwt.claims', $1, true)", [
        claims === undefined ? "" : JSON.stringify(claims),
      ]);
      await db.exec(`set local role ${role}`);
      await db.query("select permdock.refuse_stale_token()");
      return "ok";
    } catch (error) {
      return typeof error === "object" && error !== null && "code" in error
        ? String(error.code)
        : String(error);
    } finally {
      await db.exec("rollback");
    }
  };

  const token = (extra: Readonly<Record<string, unknown>> = {}) => ({
    sub: USER,
    role: "authenticated",
    authz_ver: 4,
    tenant_id: "acme",
    custom_roles_ver: 2,
    ...extra,
  });

  it("passes a token at the stored versions", async () => {
    expect(await check(token())).toBe("ok");
  });

  it("passes a token without a custom-role version or tenant", async () => {
    expect(await check(token({ custom_roles_ver: undefined }))).toBe("ok");
    expect(await check(token({ tenant_id: undefined }))).toBe("ok");
  });

  it("refuses a token behind or ahead of the authorization version", async () => {
    expect(await check(token({ authz_ver: 3 }))).toBe("PT401");
    expect(await check(token({ authz_ver: 5 }))).toBe("PT401");
  });

  it("refuses a token behind its tenant's custom roles", async () => {
    expect(await check(token({ custom_roles_ver: 1 }))).toBe("PT401");
  });

  it("refuses a signed-in token without an authz_ver claim", async () => {
    expect(await check(token({ authz_ver: undefined }))).toBe("PT401");
    expect(await check(token({ authz_ver: "4" }))).toBe("PT401");
  });

  it("refuses a token for an unknown user", async () => {
    expect(
      await check(token({ sub: "00000000-0000-4000-8000-0000000000aa" })),
    ).toBe("PT401");
  });

  it("passes a request without a user", async () => {
    expect(await check(undefined, "anon")).toBe("ok");
    expect(await check({ role: "anon" }, "anon")).toBe("ok");
    expect(await check({ sub: "", role: "service_role" })).toBe("ok");
  });

  it("is not written by default", () => {
    expect(without).not.toContain("refuse_stale_token");
  });
});
