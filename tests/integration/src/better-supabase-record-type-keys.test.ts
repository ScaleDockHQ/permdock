import { defineConfig, resolveConfig } from "better-supabase/config";
import { moduleLayout, renderBlocks } from "better-supabase/sql";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { authorizationProvider } from "permdock/better-supabase";
import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres17 } from "./support/postgres-17.ts";

import { run } from "./support/cli-run.ts";
import { startPostgres17 } from "./support/postgres-17.ts";
import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/better-supabase-record-type-keys");

const ACME = "20000000-0000-4000-8000-000000000001";
const EDITOR = "30000000-0000-4000-8000-000000000001";
const LEGACY = "30000000-0000-4000-8000-000000000002";
const PLANNER = "30000000-0000-4000-8000-000000000003";
const CALENDAR = "40000000-0000-4000-8000-000000000001";
const EVENT = "50000000-0000-4000-8000-000000000001";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role service_role nologin;
create role supabase_auth_admin nologin;
create schema auth;
create table auth.users (id uuid primary key, email text);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
create function auth.role() returns text language sql stable as $$
  select auth.jwt() ->> 'role'
$$;
grant usage on schema auth to authenticated, anon, service_role;
grant execute on all functions in schema auth to authenticated, anon, service_role;
grant usage on schema public to authenticated, anon, service_role;
-- The subjects block declares its presence policies on Supabase Realtime's table.
create schema realtime;
create table realtime.messages (topic text not null, extension text not null);
create function realtime.topic() returns text language sql stable as $$
  select nullif(current_setting('realtime.topic', true), '')
$$;
insert into auth.users (id, email) values
  ('${EDITOR}', 'editor@acme.test'),
  ('${LEGACY}', 'legacy@acme.test'),
  ('${PLANNER}', 'planner@acme.test');
create table public.organization_memberships (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null
);
grant select on public.organization_memberships to authenticated;
`;

const BLOCKS = [
  "permissions",
  "memberships",
  "organizations",
  "subjects",
  "calendar",
] as const;

/**
 * better-supabase's calendar block and subject registry with PermDock as the
 * provider, rendered as `better-supabase gen` writes them.
 */
function blocksSql(
  manifest: string,
  catalog: string,
  dir: string,
): {
  readonly provider: ReturnType<typeof authorizationProvider>;
  readonly files: readonly string[];
} {
  const provider = authorizationProvider({ manifest, catalog });
  const config = resolveConfig(
    defineConfig({
      auth: { authorization: provider },
      blocks: {
        permissions: { model: "provider" },
        memberships: {
          tables: { memberships: "public.organization_memberships" },
        },
        organizations: {},
        subjects: {},
        calendar: {},
      },
    }),
    dir,
  );
  const layout = {
    ...moduleLayout(config, undefined, undefined, undefined, {
      name: provider.name,
      scope: provider.tenantScope,
      scopes: provider.scopes.map((scope) => scope.name),
      idType: "uuid",
      functions: provider.functions,
    }),
    // The app's own table, which SETUP creates.
    ownTables: { "public.organization_memberships": "database" },
  };
  return {
    provider,
    files: renderBlocks([...BLOCKS], layout)
      .filter((file) => file.path.includes("supabase/schemas/"))
      .map((file) => file.contents),
  };
}

describe("a block record type's key from the provider's actionKeys", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-bsb-record-type-keys-"));
  let database: Postgres17 | undefined;
  let client: Client | undefined;
  let provider: ReturnType<typeof authorizationProvider> | undefined;

  beforeAll(async () => {
    const sqlPath = join(dir, "rls.sql");
    const manifestPath = join(dir, "permdock.manifest.json");
    const catalogPath = join(dir, "permissions.catalog.json");
    const generated = await rlsGenerate(["--target", "sql", "--out", sqlPath], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(`rls generate: ${generated.stdout}${generated.stderr}`);
    }
    for (const argv of [
      ["catalog", "--out", catalogPath],
      ["supabase", "inspect", "--out", manifestPath],
    ]) {
      const result = await run(argv, { cwd: FIXTURE });
      if (result.code !== 0) {
        throw new Error(`${argv.join(" ")}: ${result.stdout}${result.stderr}`);
      }
    }
    const rendered = blocksSql(
      readFileSync(manifestPath, "utf8"),
      readFileSync(catalogPath, "utf8"),
      dir,
    );
    provider = rendered.provider;

    database = await startPostgres17();
    client = new Client({ connectionString: database.url });
    await client.connect();
    await client.query(SETUP);
    // The blocks' policies call this guard, and the RLS SQL after them replaces it.
    await client.query(
      `create schema permdock;
       create function permdock.permdock_actor_may_write() returns boolean
         language sql stable as 'select true';
       grant usage on schema permdock to authenticated;`,
    );
    // The blocks' functions read PermDock's helpers, which the RLS SQL adds
    // after them.
    await client.query("set check_function_bodies = off");
    for (const file of rendered.files) {
      await client.query(file.replaceAll("reset check_function_bodies;", ""));
    }
    await client.query("set check_function_bodies = on");
    await client.query(readFileSync(sqlPath, "utf8"));
    await client.query(`
      insert into better_supabase.organizations (id, name, slug) values ('${ACME}', 'Acme', 'acme');
      insert into public.organization_memberships (organization_id, user_id, role) values
        ('${ACME}', '${EDITOR}', 'editor'),
        ('${ACME}', '${LEGACY}', 'legacy'),
        ('${ACME}', '${PLANNER}', 'planner');
      insert into better_supabase.calendars (id, tenant_id, name) values ('${CALENDAR}', '${ACME}', 'Team');
      insert into better_supabase.calendar_events (id, tenant_id, calendar_id, uid, starts_at, ends_at)
        values ('${EVENT}', '${ACME}', '${CALENDAR}', 'one', now(), now() + interval '1 hour');
    `);
  }, 300_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await client?.end();
    await database?.stop();
  });

  /** `can_subject` on the event for `action`, as `sub`. */
  const canSubject = async (sub: string, action: string): Promise<boolean> => {
    if (client === undefined)
      throw new Error("PermDock: Postgres did not start");
    await client.query("begin");
    try {
      await client.query("set local role authenticated");
      await client.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify({ sub, role: "authenticated" }),
      ]);
      const result = await client.query<{ ok: boolean }>(
        "select better_supabase.can_subject('calendar_event', $1, $2) as ok",
        [EVENT, action],
      );
      return result.rows[0]?.ok === true;
    } finally {
      await client.query("rollback");
    }
  };

  it("sends the record type and the block key the catalog answers", () => {
    expect(provider?.actionKeys).toStrictEqual({
      blocks: { calendar: { write: "agenda.write" } },
      recordTypes: { calendar_event: { write: "events.edit" } },
    });
  });

  it("checks the record type's write against the key that answers it", async () => {
    expect(await canSubject(EDITOR, "write")).toBe(true);
  });

  it("refuses a holder of the block's default key alone", async () => {
    expect(await canSubject(LEGACY, "write")).toBe(false);
  });

  it("prefers the record type's key to the block's", async () => {
    expect(await canSubject(PLANNER, "write")).toBe(false);
  });

  it("keeps the block's default for an action nothing answers", async () => {
    for (const who of [EDITOR, LEGACY, PLANNER]) {
      expect(await canSubject(who, "read")).toBe(true);
    }
  });
});
