import { PGlite } from "@electric-sql/pglite";
import { defineConfig, resolveConfig } from "better-supabase/config";
import { moduleLayout, renderBlocks } from "better-supabase/sql";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { authorizationProvider } from "permdock/better-supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { run } from "./support/cli-run.ts";
import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/better-supabase-member-inserts");

const ACME = "20000000-0000-4000-8000-000000000001";
const GLOBEX = "20000000-0000-4000-8000-000000000002";
const OWNER = "30000000-0000-4000-8000-000000000001";
const ADMIN = "30000000-0000-4000-8000-000000000002";
const MEMBER = "30000000-0000-4000-8000-000000000003";
const NEWCOMER = "30000000-0000-4000-8000-000000000004";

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
insert into auth.users (id, email) values
  ('${OWNER}', 'owner@acme.test'),
  ('${ADMIN}', 'admin@acme.test'),
  ('${MEMBER}', 'member@acme.test'),
  ('${NEWCOMER}', 'new@acme.test');
create table public.organization_memberships (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null
);
grant select, insert, update, delete on public.organization_memberships to authenticated;
`;

/**
 * better-supabase's permissions, memberships and organizations blocks over the
 * app's memberships table, with `assignmentGuard: "external"`. The insert key
 * comes from the provider's `actionKeys`, which PermDock fills from the
 * catalog's `answers`.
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
        organizations: { options: { assignmentGuard: "external" } },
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
      ...(provider.versions === undefined
        ? {}
        : { versions: provider.versions }),
    }),
    // The app's own table, which SETUP creates.
    ownTables: { "public.organization_memberships": "database" },
  };
  return {
    provider,
    files: renderBlocks(["permissions", "memberships", "organizations"], layout)
      .filter((file) => file.path.includes("supabase/schemas/"))
      .map((file) => file.contents),
  };
}

describe("client membership inserts under assignmentGuard external", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-bsb-member-inserts-"));
  let lite: PGlite | undefined;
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

    lite = new PGlite();
    await lite.exec(SETUP);
    // The blocks' functions read PermDock's helpers, which the RLS SQL adds
    // after them.
    await lite.exec("set check_function_bodies = off;");
    for (const file of rendered.files) {
      await lite.exec(file.replaceAll("reset check_function_bodies;", ""));
    }
    await lite.exec("set check_function_bodies = on;");
    await lite.exec(readFileSync(sqlPath, "utf8"));
    // The app's own policies let a signed-in user write memberships, so only
    // the triggers decide: better-supabase's identity guard and PermDock's
    // assignment check.
    await lite.exec(`
      create policy app_members_insert on public.organization_memberships
        for insert to authenticated with check (true);
      create policy app_members_update on public.organization_memberships
        for update to authenticated using (true) with check (true);
    `);
    await lite.exec(`
      insert into better_supabase.organizations (id, name, slug) values
        ('${ACME}', 'Acme', 'acme'),
        ('${GLOBEX}', 'Globex', 'globex');
      insert into public.organization_memberships (organization_id, user_id, role) values
        ('${ACME}', '${OWNER}', 'owner'),
        ('${ACME}', '${ADMIN}', 'admin'),
        ('${ACME}', '${MEMBER}', 'member');
    `);
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  /** Runs `sql` as `authenticated` for `sub` in a transaction that rolls back. */
  const as = async (sub: string, sql: string): Promise<void> => {
    if (lite === undefined) throw new Error("PermDock: PGlite did not start");
    await lite.exec("begin");
    try {
      await lite.exec("set local role authenticated");
      await lite.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify({ sub, role: "authenticated" }),
      ]);
      await lite.exec(sql);
    } finally {
      await lite.exec("rollback");
    }
  };

  const seat = (organization: string, role: string): string =>
    `insert into public.organization_memberships (organization_id, user_id, role) values ('${organization}', '${NEWCOMER}', '${role}')`;

  it("names member.add as the organizations block's insertMember key", () => {
    expect(
      provider?.actionKeys?.blocks?.["organizations"]?.["insertMember"],
    ).toBe("member.add");
  });

  it("lets a holder of the insert key seat a role PermDock lets it assign", async () => {
    await expect(as(ADMIN, seat(ACME, "member"))).resolves.toBeUndefined();
    await expect(as(OWNER, seat(ACME, "admin"))).resolves.toBeUndefined();
  });

  it("leaves the role to PermDock's assignment trigger", async () => {
    await expect(as(ADMIN, seat(ACME, "admin"))).rejects.toThrow(
      /may not assign admin/u,
    );
  });

  it("trusts a definer function with any role, so the function must ask itself", async () => {
    // What a join or invitation-accept function does, without and with the re-check.
    await lite?.exec(`
      create function public.seat_unchecked(p_organization uuid, p_role text) returns void
      language sql security definer set search_path = '' as $$
        insert into public.organization_memberships (organization_id, user_id, role)
        values (p_organization, auth.uid(), p_role)
      $$;
      create function public.seat_for(p_organization uuid, p_role text, p_creator uuid) returns void
      language plpgsql security definer set search_path = '' as $$
      begin
        if not permdock.permdock_can_assign_any_for(
          p_creator, p_role, p_organization, 'organization', p_organization::text
        ) then
          raise exception 'this link does not work' using errcode = '22023';
        end if;
        perform public.seat_unchecked(p_organization, p_role);
      end
      $$;
    `);
    const unchecked = (role: string): string =>
      `select public.seat_unchecked('${ACME}', '${role}')`;
    const checked = (role: string, creator: string): string =>
      `select public.seat_for('${ACME}', '${role}', '${creator}')`;
    await expect(as(NEWCOMER, unchecked("owner"))).resolves.toBeUndefined();
    await expect(
      as(NEWCOMER, checked("member", ADMIN)),
    ).resolves.toBeUndefined();
    await expect(as(NEWCOMER, checked("admin", ADMIN))).rejects.toThrow(
      /this link does not work/u,
    );
    await expect(as(NEWCOMER, checked("member", MEMBER))).rejects.toThrow(
      /this link does not work/u,
    );
    // No client role may ask about another user.
    await expect(
      as(
        NEWCOMER,
        `select permdock.permdock_can_assign_any_for('${OWNER}', 'member', '${ACME}', 'organization', '${ACME}')`,
      ),
    ).rejects.toMatchObject({ code: "42501" });
  });

  it("refuses an insert without the key, or into another organization", async () => {
    await expect(as(MEMBER, seat(ACME, "member"))).rejects.toThrow(
      /You may not add members to this organization/u,
    );
    await expect(as(OWNER, seat(GLOBEX, "member"))).rejects.toThrow(
      /You may not add members to this organization/u,
    );
  });

  it("refuses moving a membership to another user or organization", async () => {
    await expect(
      as(
        OWNER,
        `update public.organization_memberships set user_id = '${NEWCOMER}' where user_id = '${MEMBER}'`,
      ),
    ).rejects.toThrow(/A membership keeps its user and organization/u);
    await expect(
      as(
        OWNER,
        `update public.organization_memberships set organization_id = '${GLOBEX}' where user_id = '${MEMBER}'`,
      ),
    ).rejects.toThrow(/A membership keeps its user and organization/u);
  });
});
