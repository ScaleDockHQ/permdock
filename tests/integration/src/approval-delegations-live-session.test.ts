import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/approval-delegations-live-session");

const LEAD = "00000000-0000-4000-8000-000000000001";
const COVER = "00000000-0000-4000-8000-000000000002";
const LIVE = "11111111-1111-4111-8111-111111111111";
const EXPIRED = "22222222-2222-4222-8222-222222222222";
const SIGNED_OUT = "33333333-3333-4333-8333-333333333333";

/**
 * `better_supabase.session_active()` as the sessions block writes it, reduced
 * to the session lookup: a token without `session_id`, or with `act`, passes.
 */
const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role service_role nologin;
create role supabase_auth_admin nologin;
create schema auth;
create table auth.users (id uuid primary key);
create table auth.sessions (id uuid primary key, user_id uuid not null, not_after timestamptz);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
grant usage on schema public to authenticated, anon;
create schema better_supabase;
grant usage on schema better_supabase to authenticated;
create function better_supabase.session_active() returns boolean
language plpgsql stable security definer set search_path = '' as $$
declare
  claims jsonb := auth.jwt();
  session text := claims ->> 'session_id';
begin
  if claims -> 'act' is not null or session is null then
    return true;
  end if;
  return exists (
    select 1 from auth.sessions s
    where s.id = session::uuid
      and s.user_id = (claims ->> 'sub')::uuid
      and (s.not_after is null or s.not_after > now())
  );
end;
$$;
revoke execute on function better_supabase.session_active() from public, anon;
grant execute on function better_supabase.session_active() to authenticated;
insert into auth.users (id) values ('${LEAD}'), ('${COVER}');
insert into auth.sessions (id, user_id, not_after) values
  ('${LIVE}', '${LEAD}', null),
  ('${EXPIRED}', '${LEAD}', now() - interval '1 minute');
create table public.job (id text primary key, "orgId" text not null, "ownerId" uuid not null);
`;

const lead = (session?: string) => ({
  sub: LEAD,
  role: "authenticated",
  memberships: [{ scope: "tenant", id: "o1", roles: ["admin"] }],
  ...(session === undefined ? {} : { session_id: session }),
});

describe("rls.liveSessions on the approval store", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-approval-live-session-"));
  let lite: PGlite | undefined;

  beforeAll(async () => {
    const out = join(dir, "rls.sql");
    const generated = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    lite = new PGlite();
    await lite.exec(SETUP);
    await lite.exec(readFileSync(out, "utf8"));
    await lite.exec(
      `insert into permdock.approval_delegations (id, delegator, delegate, tenant, "from", "until") values
        ('cover', '${LEAD}', '${COVER}', 'o1', now() - interval '1 day', now() + interval '1 day');
      insert into permdock.approval_policies (id, tenant, name, body) values
        ('floor', null, 'Floor', '{"permission":"job.update","approval":{"approvers":{"kind":"role","role":"admin"}}}'::jsonb);`,
    );
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  const as = async (
    claims: Readonly<Record<string, unknown>>,
  ): Promise<{
    readonly covers: number;
    readonly policies: number;
    readonly inserted: boolean;
  }> => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    await lite.exec("begin;");
    try {
      await lite.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify(claims),
      ]);
      await lite.exec("set local role authenticated;");
      const covers = await lite.query<{ readonly n: number }>(
        "select count(*)::int as n from permdock.approval_delegations",
      );
      const policies = await lite.query<{ readonly n: number }>(
        "select count(*)::int as n from permdock.approval_policies",
      );
      let inserted = true;
      await lite.exec("savepoint write;");
      try {
        await lite.query(
          `insert into permdock.approval_delegations (delegate, tenant, "until") values ($1, 'o1', now() + interval '1 day')`,
          [COVER],
        );
      } catch {
        inserted = false;
        await lite.exec("rollback to savepoint write;");
      }
      return {
        covers: covers.rows[0]?.n ?? -1,
        policies: policies.rows[0]?.n ?? -1,
        inserted,
      };
    } finally {
      await lite.exec("rollback");
    }
  };

  it("refuses covers and approval policies to an ended session", async () => {
    const answers = {
      live: await as(lead(LIVE)),
      expired: await as(lead(EXPIRED)),
      signedOut: await as(lead(SIGNED_OUT)),
      noSession: await as(lead()),
    };
    expect(answers).toStrictEqual({
      live: { covers: 1, policies: 1, inserted: true },
      expired: { covers: 0, policies: 0, inserted: false },
      signedOut: { covers: 0, policies: 0, inserted: false },
      noSession: { covers: 1, policies: 1, inserted: true },
    });
  });

  it("keeps permdock_is_approver reading covers, which runs as its owner", async () => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    await lite.exec("begin;");
    try {
      await lite.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify({
          sub: COVER,
          role: "authenticated",
          memberships: [{ scope: "tenant", id: "o1", roles: ["admin"] }],
        }),
      ]);
      await lite.exec("set local role authenticated;");
      const result = await lite.query<{ readonly ok: boolean }>(
        "select permdock.permdock_is_approver($1::jsonb, 'o1', 'someone-else', 'job') as ok",
        [JSON.stringify({ kind: "user", id: LEAD })],
      );
      expect(result.rows[0]?.ok).toBe(true);
    } finally {
      await lite.exec("rollback");
    }
  });
});
