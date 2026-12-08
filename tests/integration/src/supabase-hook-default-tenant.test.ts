import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getPermDockSync } from "permdock";
import { subjectFromSupabase } from "permdock/supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { permissions, policy } from "../fixtures/named-scopes/policy.ts";
import { run } from "./support/cli-run.ts";

const MULTI = "00000000-0000-4000-8000-0000000000f1";
const SINGLE = "00000000-0000-4000-8000-0000000000f2";
const NONE = "00000000-0000-4000-8000-0000000000f3";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
create role service_role nologin;
create schema auth;
create table auth.users (id uuid primary key, raw_app_meta_data jsonb not null default '{}');
create function auth.uid() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claims', true)::jsonb ->> 'sub', '')::uuid
$$;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
grant usage on schema auth to supabase_auth_admin, authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon, supabase_auth_admin;
grant select on auth.users to supabase_auth_admin;
grant usage on schema public to authenticated, anon;
insert into auth.users (id) values ('${MULTI}'), ('${SINGLE}'), ('${NONE}');
create table memberships (user_id uuid not null, scope text not null, scope_id text not null, role text not null, via text);
insert into memberships values
  ('${MULTI}', 'organization', 'T', 'admin', 'staff'),
  ('${MULTI}', 'organization', 'B', 'admin', 'staff'),
  ('${SINGLE}', 'organization', 'T', 'admin', 'staff');
`;

type Claims = Record<string, unknown>;

async function hookDb(
  fixture: string,
): Promise<{ readonly db: PGlite; readonly dir: string }> {
  const dir = mkdtempSync(join(tmpdir(), "permdock-default-tenant-"));
  const generated = await run(
    [
      "rls",
      "generate",
      "--target",
      "sql",
      "--schemas",
      "migrations",
      "--split",
      "helpers,seeds,hook",
      "--out",
      `${dir}/{part}.sql`,
    ],
    {
      cwd: join(
        import.meta.dirname,
        "../fixtures/hook-default-tenant",
        fixture,
      ),
    },
  );
  if (generated.code !== 0) {
    throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
  }
  const db = new PGlite();
  await db.exec(SETUP);
  for (const part of ["helpers", "seeds", "hook"]) {
    await db.exec(readFileSync(`${dir}/${part}.sql`, "utf8"));
  }
  return { db, dir };
}

async function as<T>(
  db: PGlite,
  role: string,
  claims: Claims | null,
  sql: string,
  values: unknown[] = [],
): Promise<T> {
  await db.exec("begin");
  try {
    await db.query("select set_config('request.jwt.claims', $1, true)", [
      claims === null ? "" : JSON.stringify(claims),
    ]);
    await db.exec(`set local role ${role}`);
    const { rows } = await db.query<{ readonly value: T }>(sql, values);
    // SAFETY: each query selects one row with a `value` column of the type the caller names.
    return rows[0]?.value as T;
  } finally {
    await db.exec("rollback");
  }
}

function mint(
  db: PGlite,
  user: string,
  options: {
    readonly active?: string;
    readonly method?: string;
    readonly incoming?: Claims;
  } = {},
): Promise<Claims> {
  return as<Claims>(
    db,
    "supabase_auth_admin",
    null,
    "select permdock.custom_access_token_hook($1::jsonb) -> 'claims' as value",
    [
      JSON.stringify({
        user_id: user,
        authentication_method: options.method ?? "password",
        claims: {
          sub: user,
          role: "authenticated",
          app_metadata:
            options.active === undefined
              ? {}
              : { active_organization: options.active },
          ...options.incoming,
        },
      }),
    ],
  );
}

/** The organizations RLS lets the token update an asset in. */
async function rlsTenants(db: PGlite, claims: Claims): Promise<string[]> {
  const ids = await as<string[] | null>(
    db,
    "authenticated",
    claims,
    "select array_agg(t order by t) as value from permdock.permitted_organization_ids('asset.update') t",
  );
  return ids ?? [];
}

/**
 * The organizations the in-process check lets the same token update an asset
 * in.
 */
function inProcessTenants(claims: Claims): string[] {
  const permdock = getPermDockSync(
    policy,
    subjectFromSupabase(claims, {
      claims: { roles: "roles", tenant: "tenant_id" },
    }),
  );
  return ["B", "T"].filter((organization) =>
    permdock.can(permissions.asset.update, {
      id: "a",
      organization_id: organization,
      customer_id: "c",
    }),
  );
}

describe("the token hook's default tenant", () => {
  let first: { readonly db: PGlite; readonly dir: string };
  let none: { readonly db: PGlite; readonly dir: string };

  beforeAll(async () => {
    first = await hookDb("first");
    none = await hookDb("none");
  }, 120_000);

  afterAll(async () => {
    for (const { db, dir } of [first, none]) {
      rmSync(dir, { recursive: true, force: true });
      await db.close();
    }
  });

  it("names the only organization of a user who stored none", async () => {
    const claims = await mint(first.db, SINGLE);
    expect(claims["tenant_id"]).toBe("T");
    expect(await rlsTenants(first.db, claims)).toStrictEqual(["T"]);
    expect(inProcessTenants(claims)).toStrictEqual(["T"]);
  });

  it("names the first organization of a user in several, and RLS and the in-process check agree", async () => {
    const claims = await mint(first.db, MULTI);
    expect(claims["tenant_id"]).toBe("B");
    expect(await rlsTenants(first.db, claims)).toStrictEqual(["B"]);
    expect(inProcessTenants(claims)).toStrictEqual(["B"]);
  });

  it("keeps a stored organization the user holds, and a refresh keeps the one the token named", async () => {
    const stored = await mint(first.db, MULTI, { active: "T" });
    expect(stored["tenant_id"]).toBe("T");
    expect(await rlsTenants(first.db, stored)).toStrictEqual(["T"]);
    expect(inProcessTenants(stored)).toStrictEqual(["T"]);
    const refreshed = await mint(first.db, MULTI, {
      method: "token_refresh",
      incoming: stored,
    });
    expect(refreshed["tenant_id"]).toBe("T");
  });

  it("names no organization the user does not hold", async () => {
    const stranger = await mint(first.db, MULTI, { active: "Z" });
    expect(stranger["tenant_id"]).toBeUndefined();
    const forged = await mint(first.db, SINGLE, {
      method: "token_refresh",
      incoming: { tenant_id: "B" },
    });
    expect(forged["tenant_id"]).toBeUndefined();
    const lonely = await mint(first.db, NONE);
    expect(lonely["tenant_id"]).toBeUndefined();
    expect(await rlsTenants(first.db, lonely)).toStrictEqual([]);
  });

  it("leaves the claim unset with defaultTenant false, where RLS allows every member organization and the in-process check none", async () => {
    const claims = await mint(none.db, MULTI);
    expect(claims["tenant_id"]).toBeUndefined();
    expect(await rlsTenants(none.db, claims)).toStrictEqual(["B", "T"]);
    expect(inProcessTenants(claims)).toStrictEqual([]);
  });
});
