import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { startPostgres } from "./support/postgres.ts";
import { hookGenerate, rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/assignments-provider-transaction");

const ADMIN = "00000000-0000-4000-8000-0000000000f2";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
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
insert into auth.users (id) values ('${ADMIN}');
create table public.organization_members (
  organization_id text not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
insert into public.organization_members values ('acme', '${ADMIN}', 'admin');
grant select, delete on public.organization_members to tester;
create table public.invitations (organization_id text, email text not null, role text not null);
create table public.job (id text primary key, "orgId" text not null);
`;

/**
 * Stores `p_fake` under the transaction key of `permitted_tenant_ids(p_grant)`,
 * so a later statement that answers `p_fake` read the memo instead of the
 * membership table.
 */
const SEED = `
create function public.seed_transaction_memo(p_grant text, p_fake text)
returns void
language plpgsql
as $$
begin
  perform set_config(
    'permdock.m.tenant.k' || (hashtext(p_grant) & 1023)::text,
    md5(concat_ws('|',
      (select permdock.permdock_user_id())::text,
      p_grant,
      coalesce((select auth.jwt()) ->> 'authz_ver', ''),
      coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0'),
      coalesce((select auth.jwt()) ->> 'session_id', ''),
      md5(coalesce(current_setting('request.jwt.claims', true), '')),
      coalesce((select permdock.permdock_authz_version_current())::text, ''),
      transaction_timestamp()::text
    )) || E'\\n' || array[p_fake]::text[]::text,
    true
  );
end;
$$;
grant execute on function public.seed_transaction_memo(text, text) to authenticated;
`;

const CLAIMS = (extra: Readonly<Record<string, unknown>> = {}): string =>
  JSON.stringify({ sub: ADMIN, role: "authenticated", ...extra });

describe("rls.memoLifetime 'transaction' against Postgres", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-memo-tx-"));
  let db: Postgres | undefined;

  beforeAll(async () => {
    const out = join(dir, "rls.sql");
    const generated = await rlsGenerate(["--target", "sql", "--out", out], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    const hookOut = join(dir, "hook.sql");
    const hook = await hookGenerate(["--out", hookOut], { cwd: FIXTURE });
    if (hook.code !== 0) {
      throw new Error(`hook generate: ${hook.stdout}${hook.stderr}`);
    }
    db = await startPostgres([
      SETUP,
      readFileSync(out, "utf8"),
      readFileSync(hookOut, "utf8"),
      `insert into permdock.permdock_authz_version (user_id, version) values ('${ADMIN}', 0)`,
      SEED,
    ]);
  }, 180_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  const target = (): Postgres => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres did not start");
    }
    return db;
  };

  async function inTransaction(
    work: (ids: () => Promise<readonly string[]>) => Promise<void>,
  ): Promise<void> {
    const { tester } = target();
    await tester.query("begin");
    try {
      await tester.query("set local role authenticated");
      await tester.query("select set_config('request.jwt.claims', $1, true)", [
        CLAIMS(),
      ]);
      await work(async () => {
        const result = await tester.query<{ readonly ids: string[] }>(
          "select coalesce(array(select i::text from permdock.permitted_tenant_ids('job.read') i order by 1), '{}') as ids",
        );
        return result.rows[0]?.ids ?? [];
      });
    } finally {
      await tester.query("rollback");
    }
  }

  const seed = async (): Promise<void> => {
    await target().tester.query(
      "select public.seed_transaction_memo('job.read', 'fake')",
    );
  };

  it("answers a later statement of the transaction from the memo", async () => {
    await inTransaction(async (ids) => {
      expect(await ids()).toStrictEqual(["acme"]);
      await seed();
      expect(await ids()).toStrictEqual(["fake"]);
    });
  });

  it("starts each transaction with no memo", async () => {
    await inTransaction(async (ids) => {
      await seed();
      expect(await ids()).toStrictEqual(["fake"]);
    });
    await inTransaction(async (ids) => {
      expect(await ids()).toStrictEqual(["acme"]);
    });
  });

  it("evaluates again after any claim changes", async () => {
    await inTransaction(async (ids) => {
      await seed();
      await target().tester.query(
        "select set_config('request.jwt.claims', $1, true)",
        [CLAIMS({ tenant_id: "acme" })],
      );
      expect(await ids()).toStrictEqual(["acme"]);
    });
  });

  it("evaluates again after another session commits a version bump", async () => {
    await inTransaction(async (ids) => {
      await seed();
      expect(await ids()).toStrictEqual(["fake"]);
      await target().admin.query(
        `update permdock.permdock_authz_version set version = version + 1 where user_id = '${ADMIN}'`,
      );
      expect(await ids()).toStrictEqual(["acme"]);
    });
  });

  it("evaluates again after a membership write in the transaction", async () => {
    await inTransaction(async (ids) => {
      expect(await ids()).toStrictEqual(["acme"]);
      await target().tester.query("reset role");
      await target().tester.query(
        `delete from public.organization_members where user_id = '${ADMIN}'`,
      );
      await target().tester.query("set local role authenticated");
      expect(await ids()).toStrictEqual([]);
    });
  });

  it("caches permdock_authz_version_current per statement and refreshes on the next statement", async () => {
    await inTransaction(async () => {
      // First statement: populates permdock.m.ver and serves repeated calls from the GUC.
      const before = await target().tester.query<{
        readonly v1: string | null;
        readonly v2: string | null;
        readonly guc: string | null;
      }>(
        `select
          (select permdock.permdock_authz_version_current())::text as v1,
          (select permdock.permdock_authz_version_current())::text as v2,
          nullif(current_setting('permdock.m.ver', true), '') as guc`,
      );
      expect(before.rows[0]?.v1).toBe(before.rows[0]?.v2);
      expect(before.rows[0]?.guc).toContain("\n");

      // Another session commits a bump; the next statement advances statement_timestamp() and sees it.
      await target().admin.query(
        `update permdock.permdock_authz_version set version = version + 1 where user_id = '${ADMIN}'`,
      );
      const after = await target().tester.query<{ readonly v: string | null }>(
        "select permdock.permdock_authz_version_current()::text as v",
      );
      expect(Number(after.rows[0]?.v)).toBe(Number(before.rows[0]?.v1) + 1);
    });
  });

  it("memoises permitted_tenant_ids_by_permission across statements in one transaction", async () => {
    await inTransaction(async () => {
      const first = await target().tester.query<{
        readonly ids: string[];
        readonly guc: string | null;
      }>(
        `select
          array(select permdock.permitted_tenant_ids_by_permission('job.read')) as ids,
          nullif(current_setting('permdock.m.by_perm_tenant.k' || (hashtext('job.read') & 1023)::text, true), '') as guc`,
      );
      expect(first.rows[0]?.ids).toStrictEqual(["acme"]);
      expect(first.rows[0]?.guc).toContain("\n{acme}");
      // Overwrite the stored payload with the same discriminator so the next statement proves a hit.
      const disc = (first.rows[0]?.guc ?? "").split("\n")[0];
      await target().tester.query(
        "select set_config('permdock.m.by_perm_tenant.k' || (hashtext('job.read') & 1023)::text, $1, true)",
        [`${disc ?? ""}\n{fake}`],
      );
      const hit = await target().tester.query<{ readonly ids: string[] }>(
        "select array(select permdock.permitted_tenant_ids_by_permission('job.read')) as ids",
      );
      expect(hit.rows[0]?.ids).toStrictEqual(["fake"]);
      // A version bump from another session invalidates the transaction memo.
      await target().admin.query(
        `update permdock.permdock_authz_version set version = version + 1 where user_id = '${ADMIN}'`,
      );
      const refreshed = await target().tester.query<{ readonly ids: string[] }>(
        "select array(select permdock.permitted_tenant_ids_by_permission('job.read')) as ids",
      );
      expect(refreshed.rows[0]?.ids).toStrictEqual(["acme"]);
    });
  });
});
