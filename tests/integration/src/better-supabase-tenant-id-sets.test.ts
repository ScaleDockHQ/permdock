import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres17 } from "./support/postgres-17.ts";

import { startPostgres17 } from "./support/postgres-17.ts";

const ROOT = join(import.meta.dirname, "..");
const MANIFEST = join(
  ROOT,
  "fixtures/better-supabase-provider-only/permdock.manifest.json",
);
const BIN = join(ROOT, "node_modules/.bin/better-supabase");

// Two tables whose tenant column a policy helper reads, so BS213 checks who
// may write it. `pinned` holds every write to a tenant the caller has the key
// in with PermDock's id-set helper; `open` lets any signed-in user write any
// tenant.
const SETUP = `
create role anon nologin;
create role authenticated nologin;
create role service_role nologin;
create schema permdock;
grant usage on schema permdock, public to anon, authenticated, service_role;
create function permdock.permitted_organization_ids(p_grant text) returns setof text
  language sql stable as $$ select null::text where false $$;
grant execute on function permdock.permitted_organization_ids(text) to authenticated;
create table public.pinned (id uuid primary key default gen_random_uuid(), organization_id text not null);
create table public.open (id uuid primary key default gen_random_uuid(), organization_id text not null);
create function public.tenant_of(p_id uuid) returns text language sql stable as $$
  select coalesce(
    (select p.organization_id from public.pinned p where p.id = p_id),
    (select o.organization_id from public.open o where o.id = p_id)
  )
$$;
alter table public.pinned enable row level security;
alter table public.open enable row level security;
grant select, insert, update on public.pinned, public.open to authenticated;
create policy pinned_select on public.pinned for select to authenticated
  using (public.tenant_of(id) is not null);
create policy open_select on public.open for select to authenticated
  using (public.tenant_of(id) is not null);
create policy pinned_insert on public.pinned for insert to authenticated
  with check (organization_id = any(array(select permdock.permitted_organization_ids('projects.update'))));
create policy pinned_update on public.pinned for update to authenticated
  using (organization_id = any(array(select permdock.permitted_organization_ids('projects.update'))))
  with check (organization_id in (select permdock.permitted_organization_ids('projects.update')));
create policy open_insert on public.open for insert to authenticated with check (true);
create policy open_update on public.open for update to authenticated using (true) with check (true);
`;

/**
 * A config over the provider as PermDock builds it, or with its `tenantIdSets`
 * taken out, to show what the field does.
 */
function config(withIdSets: boolean): string {
  return `import { defineConfig } from "better-supabase/config";
import { readFileSync } from "node:fs";
import { authorizationProvider } from "permdock/better-supabase";

const { tenantIdSets, ...rest } = authorizationProvider({
  manifest: readFileSync(${JSON.stringify(MANIFEST)}, "utf8"),
});

export default defineConfig({
  auth: { authorization: ${withIdSets ? "{ ...rest, tenantIdSets }" : "rest"} },
});
`;
}

describe("BS213 over PermDock's tenant id-set helper", () => {
  const tmp = join(ROOT, "tmp");
  mkdirSync(tmp, { recursive: true });
  // Under the integration workspace, so the config resolves permdock and better-supabase.
  const dir = mkdtempSync(join(tmp, "bs213-id-sets-"));
  let database: Postgres17 | undefined;

  beforeAll(async () => {
    database = await startPostgres17();
    const client = new Client({ connectionString: database.url });
    await client.connect();
    try {
      await client.query(SETUP);
    } finally {
      await client.end();
    }
  }, 300_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await database?.stop();
  });

  /** The tables BS213 reports, with or without the provider's `tenantIdSets`. */
  const reported = (withIdSets: boolean): readonly string[] => {
    if (database === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    writeFileSync(join(dir, "better-supabase.config.ts"), config(withIdSets));
    const result = spawnSync(
      BIN,
      [
        "doctor",
        "--only",
        "BS213",
        "--db-url-stdin",
        "--fail-on",
        "never",
        "--json",
        "--agent",
        "no",
        "--no-color",
      ],
      {
        cwd: dir,
        encoding: "utf8",
        input: database.url,
        env: { ...process.env, DATABASE_URL: "", SUPABASE_DB_URL: "" },
      },
    );
    if (result.status !== 0) {
      throw new Error(
        `better-supabase doctor: ${result.stdout}${result.stderr}`,
      );
    }
    const text = JSON.stringify(JSON.parse(result.stdout));
    return ["public.pinned", "public.open"].filter((table) =>
      text.includes(table),
    );
  };

  it("counts a tenant column the id-set helper pins, from the provider's default tenantIdSets", () => {
    expect(reported(true)).toStrictEqual(["public.open"]);
  });

  it("reports both tables when tenantIdSets is taken out", () => {
    expect(reported(false)).toStrictEqual(["public.pinned", "public.open"]);
  });

  it("keeps the manifest's own permission filters to the active-tenant helpers", () => {
    const manifest: unknown = JSON.parse(readFileSync(MANIFEST, "utf8"));
    expect(JSON.stringify(manifest)).not.toContain(
      '"name":"permdock.permitted_organization_ids","keyPosition"',
    );
  });
});
