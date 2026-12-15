import { actCases } from "better-supabase/testing";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

const USER = "00000000-0000-4000-8000-0000000000e1";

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
grant usage on schema auth, public to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
create table public.organization_members (
  organization_id text not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
create table public.job (id text primary key, "orgId" text not null, title text);
create table public.support_sessions (
  id text primary key,
  ended_at timestamptz,
  expires_at timestamptz not null
);
insert into public.support_sessions values ('live', null, now() + interval '1 hour');
`;

/**
 * better-supabase's `actor_may_write()` and `permdock_actor_may_write()` answer
 * for the same token, so every act case better-supabase ships runs here with
 * its own `mayWrite`.
 */
describe("permdock_actor_may_write() against better-supabase's act cases", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-act-parity-"));
  let db: Postgres | undefined;

  beforeAll(async () => {
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: join(import.meta.dirname, "../fixtures/act-parity"),
    });
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}`);
    }
    db = await startPostgres([SETUP, readFileSync(out, "utf8")]);
  }, 240_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  const mayWrite = async (
    claims: Readonly<Record<string, unknown>>,
  ): Promise<unknown> => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const target = db;
    let answer: unknown;
    await target.as(
      {
        role: "authenticated",
        settings: {
          "request.jwt.claims": JSON.stringify({ sub: USER, ...claims }),
        },
      },
      async () => {
        const { rows } = await target.tester.query<{ ok: boolean }>(
          "select permdock.permdock_actor_may_write() as ok",
        );
        answer = rows[0]?.ok;
      },
    );
    return answer;
  };

  it.each([...actCases.cases])("answers $name", async (actCase) => {
    expect(await mayWrite(actCase.claims)).toBe(actCase.mayWrite);
  });

  it("lets a live support session with read_only false write, and no ended one", async () => {
    const act = {
      kind: "support",
      sub: "admin-1",
      session_id: "live",
      read_only: false,
    };
    expect(await mayWrite({ act })).toBe(true);
    await db?.admin.query(
      "update public.support_sessions set ended_at = now()",
    );
    expect(await mayWrite({ act })).toBe(false);
  });
});
