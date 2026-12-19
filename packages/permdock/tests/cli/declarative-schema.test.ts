import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { run } from "../../src/cli/core/run.ts";
import { jsonData } from "./envelope.ts";
import { rlsGenerate, hookGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const POLICY = join(HERE, "../fixtures/named-scopes.ts");
const SUPABASE = join(HERE, "../../src/supabase/index.ts");
const TMP = join(HERE, "../../tmp");
const OUT = "supabase/schemas/identity/056_permdock_{part}.sql";
const GRANTS = "supabase/migrations/20260101000000_permdock_grants.sql";
const SEEDS = "supabase/migrations/20260101000001_permdock_seeds.sql";

const UNDIFFED = /^(?:grant|revoke) .* on (?:schema|function) /mu;

const temps: string[] = [];

describe("declarative schema", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function project(
    hook = true,
    rls = "",
    schemas: string | null = "migra",
    hookFields = "",
  ): string {
    mkdirSync(TMP, { recursive: true });
    const cwd = mkdtempSync(join(TMP, "declarative-"));
    temps.push(cwd);
    writeFileSync(
      join(cwd, "permdock.config.ts"),
      `import { junctionMembershipSource, tableMembershipSource } from ${JSON.stringify(SUPABASE)};
const memberships = [
  tableMembershipSource({ table: 'memberships', columns: { via: 'via', expiresAt: 'expires_at' } }),
  junctionMembershipSource({ table: 'contacts', scope: 'customer', id: 'customer_id', within: { organization: 'organization_id' }, roles: ['contact'], via: 'contact' }),
];
export default {
  permissions: ${JSON.stringify(POLICY)},
  policy: ${JSON.stringify(POLICY)},
  rls: { dialect: 'supabase', actions: { accept: 'none', disable: 'none', pay: 'none' }, membershipSources: memberships${rls} },
  supabase: { ${hook ? `hook: { memberships${hookFields === "" ? "" : `, ${hookFields}`} },` : ""} ${schemas === null ? "" : `schemas: '${schemas}'`} },
};
`,
    );
    return cwd;
  }

  const read = (cwd: string, rel: string) =>
    readFileSync(join(cwd, rel), "utf8");

  const part = (name: string) => OUT.replace("{part}", name);

  const generate = (cwd: string, extra: readonly string[] = []) =>
    rlsGenerate(
      [
        "--target",
        "sql",
        "--split",
        "helpers,seeds,policies,hook",
        "--out",
        OUT,
        "--seeds-out",
        SEEDS,
        "--grants-out",
        GRANTS,
        ...extra,
      ],
      { cwd },
    );

  describe("rls generate --split and --grants-out under migra", () => {
    it("--no-seeds writes no seeds part and refuses --seeds-out beside it", async () => {
      const cwd = project();
      const result = await generate(cwd, ["--no-seeds"]);
      expect(result.code).toBe(2);
      expect(result.stderr).toContain(
        "rls({ seeds: false }) and rls({ seeds: { out } }) exclude",
      );
      const bare = await rlsGenerate(
        [
          "--target",
          "sql",
          "--split",
          "helpers,policies,hook",
          "--out",
          OUT,
          "--grants-out",
          GRANTS,
          "--no-seeds",
        ],
        { cwd },
      );
      expect(bare.code).toBe(0);
      expect(existsSync(join(cwd, SEEDS))).toBe(false);
      expect(read(cwd, part("helpers"))).toContain("permdock_has(");
    });

    it("writes helpers, policies and hook parts, and moves what db diff drops out", async () => {
      const cwd = project();
      const result = await generate(cwd);
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        `wrote ${part("helpers")}, ${SEEDS}, ${part("policies")}, ${part("hook")}, ${GRANTS}`,
      );
      const helpers = read(cwd, part("helpers"));
      expect(helpers).toContain('function "permdock".permdock_has(');
      expect(helpers).toContain(
        'function "permdock".member_organization_ids()',
      );
      expect(helpers).not.toContain("create policy");
      const policies = read(cwd, part("policies"));
      expect(policies).toContain("create policy");
      expect(policies).not.toContain("create or replace function");
      const hook = read(cwd, part("hook"));
      expect(hook).toContain("custom_access_token_hook(event jsonb)");
      expect(hook).toContain(
        `-- what supabase db diff drops from this part is in ${GRANTS}`,
      );
      expect(hook).not.toMatch(UNDIFFED);
      expect(hook).not.toContain(
        'grant select on table "public"."memberships" to supabase_auth_admin;',
      );
      expect(hook).toContain('"permdock_auth_admin_read_version"');
      expect(helpers).not.toMatch(UNDIFFED);
      const grants = read(cwd, GRANTS);
      expect(grants.split("\n", 1)[0]).toBe(
        "-- permdock:grants v1 schema=permdock",
      );
      expect(grants).not.toContain(
        'grant usage on schema "public" to supabase_auth_admin;',
      );
      expect(grants).toContain(
        'grant execute on function "permdock".custom_access_token_hook(jsonb) to supabase_auth_admin;',
      );
      expect(grants).toContain(
        'revoke execute on function "permdock".custom_access_token_hook(jsonb) from authenticated, anon, public;',
      );
      expect(grants).toContain(
        'revoke execute on function "permdock".permdock_bump_authz_version() from public, anon, authenticated;',
      );
      expect(grants).toContain('revoke all on schema "permdock" from public;');
      expect(
        grants
          .split("\n")
          .filter((line) => line.includes(" on table "))
          .filter((line) => !line.includes('"permdock".permission_keys ')),
      ).toStrictEqual([]);
      expect(grants).not.toContain("create policy");
      expect(`${helpers}${policies}${hook}${grants}`).not.toMatch(
        /service_role/iu,
      );
    });

    it("moves the helpers' grants and view options to --grants-out", async () => {
      const cwd = project(false);
      writeFileSync(
        join(cwd, "permdock.config.ts"),
        read(cwd, "permdock.config.ts").replace(
          "membershipSources: memberships",
          "memberships: { scopes: { organization: { table: 'memberships', user: 'user_id', role: 'role', columns: { organization: 'organization_id' } } } }, authorize: 'database', customRoles: true",
        ),
      );
      const helpersOnly = [
        "--split",
        "helpers,seeds",
        "--out",
        OUT,
        "--seeds-out",
        SEEDS,
      ];
      const full = await rlsGenerate(helpersOnly, { cwd });
      expect(full.code).toBe(0);
      const inline = read(cwd, part("helpers"));
      const result = await rlsGenerate(
        [...helpersOnly, "--grants-out", GRANTS],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        `wrote ${part("helpers")}, ${SEEDS}, ${GRANTS}`,
      );
      const helpers = read(cwd, part("helpers"));
      expect(helpers.split("\n").slice(0, 3)).toStrictEqual([
        "-- generated by permdock generate --only rls",
        `-- what supabase db diff drops from this part is in ${GRANTS}`,
        "-- fail-closed: never target a bypass role",
      ]);
      expect(helpers).not.toMatch(UNDIFFED);
      expect(helpers).toContain(
        'revoke all on table "permdock".custom_role_permissions from anon, authenticated, public;',
      );
      expect(helpers).not.toContain(
        'revoke all on table "permdock".permdock_ceiling',
      );
      expect(helpers).toContain(
        'create or replace view "permdock".permdock_ceiling with (security_invoker = true) as',
      );
      const grants = read(cwd, GRANTS);
      expect(grants.split("\n", 1)[0]).toBe(
        "-- permdock:grants v1 schema=permdock",
      );
      expect(grants).toContain(
        'alter view "permdock".permdock_ceiling set (security_invoker = true);',
      );
      const moved = inline
        .split("\n")
        .filter(
          (line) =>
            UNDIFFED.test(line) ||
            line.startsWith(
              'revoke all on table "permdock".permdock_ceiling ',
            ) ||
            line.startsWith(
              'revoke all on table "permdock".permission_keys ',
            ) ||
            line.startsWith(
              'grant select on table "permdock".permission_keys ',
            ),
        );
      expect(moved).toContain(
        'grant execute on function "permdock".permdock_has(text) to authenticated;',
      );
      expect(moved).toContain(
        'revoke all on table "permdock".permdock_ceiling from anon, authenticated, public;',
      );
      const authAdmin = (line: string): boolean =>
        line.endsWith(" to supabase_auth_admin;");
      const plain = moved.filter((line) => !authAdmin(line));
      const views = [
        'alter view "permdock".permdock_ceiling set (security_invoker = true);',
        'alter view "permdock".permission_keys set (security_invoker = true);',
      ];
      expect(
        grants.split("\n").filter((line) => views.includes(line)),
      ).toStrictEqual(views);
      expect(
        grants
          .split("\n")
          .slice(2)
          .filter((line) => !views.includes(line)),
      ).toStrictEqual([
        ...plain,
        "do $permdock$ begin",
        "  if exists (select 1 from pg_catalog.pg_roles where rolname = 'supabase_auth_admin') then",
        ...moved.filter(authAdmin).map((line) => `    ${line}`),
        "  end if;",
        "end",
        "$permdock$;",
        "",
      ]);
      expect(grants).not.toContain("custom_role_permissions");
      expect(grants).not.toMatch(/service_role/iu);
      const check = await rlsGenerate(
        [...helpersOnly, "--grants-out", GRANTS, "--check"],
        { cwd },
      );
      expect(check.stdout).toContain("generate --only rls up to date");
    });

    it("puts the helpers' grants before the hook's in one file", async () => {
      const cwd = project();
      const result = await generate(cwd);
      expect(result.code).toBe(0);
      const grants = read(cwd, GRANTS);
      const helper = grants.indexOf(
        'grant execute on function "permdock".permdock_has(text) to authenticated;',
      );
      const hook = grants.indexOf("custom_access_token_hook(jsonb)");
      expect(helper).toBeGreaterThan(0);
      expect(hook).toBeGreaterThan(helper);
      expect(read(cwd, part("helpers"))).not.toMatch(/^grant /mu);
    });

    it("checks every part and names the one that drifted", async () => {
      const cwd = project();
      expect((await generate(cwd)).code).toBe(0);
      const { stdout } = await generate(cwd, ["--check"]);
      expect(stdout).toContain("generate --only rls up to date");
      writeFileSync(join(cwd, GRANTS), "-- edited\n");
      rmSync(join(cwd, part("policies")));
      const drift = await generate(cwd, ["--check"]);
      expect(drift.code).toBe(1);
      expect(drift.stdout).toContain(
        `generate --only rls drift: policies: missing ${part("policies")}`,
      );
      expect(drift.stdout).toContain(
        `generate --only rls drift: grants: ${GRANTS}`,
      );
    });

    it("writes only the parts it is given, and prints the grants with -", async () => {
      const cwd = project();
      const result = await rlsGenerate(
        ["--split", "hook", "--out", OUT, "--grants-out", "-"],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(existsSync(join(cwd, part("policies")))).toBe(false);
      expect(existsSync(join(cwd, part("helpers")))).toBe(false);
      expect(read(cwd, part("hook"))).toContain(
        "-- what supabase db diff drops from this part is in a separate migration",
      );
      expect(result.stdout).toContain("-- permdock:grants v1 schema=permdock");
    });

    it("writes the role_permissions rows as their own seeds migration", async () => {
      const cwd = project();
      const result = await rlsGenerate(
        ["--split", "helpers,seeds", "--out", OUT, "--seeds-out", SEEDS],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(`wrote ${part("helpers")}, ${SEEDS}`);
      const helpers = read(cwd, part("helpers"));
      expect(helpers).toContain(
        'create table if not exists "permdock".role_permissions',
      );
      expect(helpers).not.toContain('insert into "permdock".role_permissions');
      const seeds = read(cwd, SEEDS);
      expect(seeds.split("\n", 1)[0]).toBe(
        "-- permdock:seeds v1 schema=permdock",
      );
      expect(seeds).toContain(
        'insert into "permdock".role_permissions (role, permission, grant_key, scope, effect) values',
      );
      expect(existsSync(join(cwd, part("seeds")))).toBe(false);
      const stray = await rlsGenerate(
        ["--split", "policies", "--out", OUT, "--seeds-out", SEEDS],
        { cwd },
      );
      expect(stray.code).toBe(2);
      expect(stray.stderr).toContain(
        "rls({ seeds: { out } }) needs the seeds part",
      );
      const inline = await rlsGenerate(["--split", "helpers", "--out", OUT], {
        cwd,
      });
      expect(inline.code).toBe(2);
      expect(inline.stderr).toContain(
        "rls.split with helpers under migra needs the seeds part with rls({ seeds: { out } })",
      );
      const unplaced = await rlsGenerate(
        ["--split", "helpers,seeds", "--out", OUT],
        { cwd },
      );
      expect(unplaced.code).toBe(2);
      expect(unplaced.stderr).toContain(
        "rls.split with seeds under migra needs rls({ seeds: { out } })",
      );
    });

    it("writes the indexes the policies and helpers read through as their own part", async () => {
      const cwd = project();
      const unsplit = await generate(cwd);
      expect(unsplit.stdout).toContain(
        "index suggestion: create index on public.memberships (user_id, scope, scope_id), or add indexes to rls.split",
      );
      const result = await rlsGenerate(
        ["--split", "indexes,policies", "--out", OUT],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stdout).not.toContain("index suggestion");
      const indexes = read(cwd, part("indexes"));
      expect(indexes.split("\n", 1)[0]).toBe("-- permdock:indexes v1");
      expect(indexes).toContain(
        'create index if not exists "permdock_memberships_user_id_scope_scope_id_cov_idx" on "public"."memberships" ("user_id", "scope", "scope_id") include ("role");',
      );
      expect(indexes).toContain(
        'create index if not exists "permdock_contacts_user_id_customer_id_idx" on "public"."contacts" ("user_id", "customer_id");',
      );
      expect(indexes).toContain(
        'create index if not exists "permdock_invoice_organization_id_idx" on "public"."invoice" ("organization_id");',
      );
      expect(indexes).not.toContain('("status")');
    });

    it("indexes only mapped resources with --helpers-only, and names the unmapped ones", async () => {
      const cwd = project(
        true,
        ", helpersOnly: true, tables: { invoice: 'invoices', quote: 'quotes' }",
      );
      const result = await rlsGenerate(
        [
          "--split",
          "helpers,seeds,indexes",
          "--out",
          OUT,
          "--seeds-out",
          SEEDS,
        ],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        "no index is suggested for resources without an rls.tables entry: asset; map each one that is a table",
      );
      const indexes = read(cwd, part("indexes"));
      expect(indexes).toContain('on "public"."invoices" ("organization_id");');
      expect(indexes).toContain(
        'on "public"."memberships" ("user_id", "scope", "scope_id") include ("role");',
      );
      expect(indexes).not.toContain('"public"."asset"');
      expect(indexes).not.toContain('"public"."invoice"');
    });

    it("indexes the tenant column of hand-written policies with --helpers-only unless a full index leads with it", async () => {
      const cwd = project(
        true,
        ", helpersOnly: true, tables: { invoice: 'invoices', quote: 'quotes' }",
      );
      mkdirSync(join(cwd, "supabase/schemas"), { recursive: true });
      writeFileSync(
        join(cwd, "supabase/schemas/notes.sql"),
        `create table public.notes (id uuid primary key, organization_id uuid not null);
create table public.tags (id uuid primary key, organization_id uuid not null);
create index tags_organization_id_idx on public.tags (organization_id);
create table public.files (id uuid primary key, organization_id uuid, deleted_at timestamptz);
create index files_live_idx on public.files (organization_id) where deleted_at is null;
create table public.links (id uuid primary key, organization_id uuid);
create index links_set_idx on public.links (organization_id) where organization_id is not null;
create policy files_read on public.files for select to authenticated
  using (organization_id = any(array(select permdock.permitted_organization_ids('invoice.read'))));
create policy links_read on public.links for select to authenticated
  using (organization_id = any(array(select permdock.permitted_organization_ids('invoice.read'))));
create policy notes_read on public.notes for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids('invoice.read')));
create policy tags_read on public.tags for select to authenticated
  using (organization_id = any(array(select permdock.permitted_organization_ids('invoice.read'))));
`,
      );
      const result = await rlsGenerate(
        [
          "--split",
          "helpers,seeds,indexes",
          "--out",
          OUT,
          "--seeds-out",
          SEEDS,
        ],
        { cwd },
      );
      expect(result.code).toBe(0);
      const indexes = read(cwd, part("indexes"));
      expect(indexes).toContain(
        'create index if not exists "permdock_notes_organization_id_idx" on "public"."notes" ("organization_id");',
      );
      expect(indexes).not.toContain('"public"."tags"');
      // a partial index cannot serve an unfiltered read; one on is not null can
      expect(indexes).toContain(
        'create index if not exists "permdock_files_organization_id_idx" on "public"."files" ("organization_id");',
      );
      expect(indexes).not.toContain('"public"."links"');
    });

    it("keeps policies on unmapped resources and warns that they target the resource name", async () => {
      const cwd = project(
        true,
        ", tables: { invoice: 'invoices', quote: 'quotes' }",
      );
      const result = await rlsGenerate(
        ["--split", "indexes,policies", "--out", OUT],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        "policies for resources without an rls.tables entry target a table named after the resource: public.asset; map each one to its table",
      );
      expect(read(cwd, part("indexes"))).toContain('on "public"."asset"');
    });

    it("refuses a split without {part}, grants without the helpers or hook part, and a hook part without supabase.hook", async () => {
      const cwd = project(false);
      const noPart = await rlsGenerate(
        ["--split", "helpers,policies", "--out", "rls.sql"],
        { cwd },
      );
      expect(noPart.code).toBe(2);
      expect(noPart.stderr).toContain(
        "rls.split under migra needs {part} in rls.out",
      );
      const noHook = await rlsGenerate(
        ["--split", "policies", "--out", OUT, "--grants-out", GRANTS],
        { cwd },
      );
      expect(noHook.code).toBe(2);
      expect(noHook.stderr).toContain(
        "rls({ grantsOut }) needs the helpers or hook part in rls.split",
      );
      const plain = await rlsGenerate(["--grants-out", GRANTS], { cwd });
      expect(plain.code).toBe(2);
      const unconfigured = await rlsGenerate(
        ["--split", "hook", "--out", OUT],
        { cwd },
      );
      expect(unconfigured.code).toBe(2);
      expect(unconfigured.stderr).toContain("needs supabase.hook");
      const unknown = await rlsGenerate(
        ["--split", "helpers,views", "--out", OUT],
        { cwd },
      );
      expect(unknown.code).toBe(2);
      expect(unknown.stderr).toContain(
        "takes helpers, seeds, indexes, policies and hook",
      );
    });
  });

  const pgDelta = (cwd: string, extra = "", enabled = "true"): void => {
    mkdirSync(join(cwd, "supabase"), { recursive: true });
    writeFileSync(
      join(cwd, "supabase/config.toml"),
      `[experimental.pgdelta]\nenabled = ${enabled}\n${extra}`,
    );
  };

  describe("rls generate follows part", () => {
    const FOLLOWS =
      ", tables: { asset: { table: 'public.assets', follows: { 'public.asset_parties': 'asset_id' } } }";

    it("writes follows policies under pg-delta without the policies part, and writes it again unchanged", async () => {
      const cwd = project(true, FOLLOWS, null);
      pgDelta(cwd);
      const args = ["--split", "helpers,seeds", "--seeds-out", SEEDS];
      const first = await rlsGenerate(args, { cwd });
      expect(first.code).toBe(0);
      const follows = read(cwd, "supabase/schemas/permdock/follows.sql");
      expect(follows).toContain('"permdock_follow_asset_parties_select"');
      expect(follows).toContain('on "public"."asset_parties"');
      expect(follows).not.toContain("drop policy");
      expect(
        existsSync(join(cwd, "supabase/schemas/public/policies/permdock.sql")),
      ).toBe(false);
      expect(first.stdout + first.stderr).toContain(
        "the rls.tables.<resource>.follows policies are still written to the follows part",
      );
      const checked = await rlsGenerate([...args, "--check"], { cwd });
      expect(checked.code).toBe(0);
    });

    it("keeps follows out of the policies part and writes it beside under {part}", async () => {
      const cwd = project(true, FOLLOWS, "migra");
      const result = await rlsGenerate(
        [
          "--split",
          "helpers,seeds,policies",
          "--out",
          OUT,
          "--seeds-out",
          SEEDS,
        ],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(read(cwd, part("policies"))).not.toContain("asset_parties");
      expect(read(cwd, part("follows"))).toContain("asset_parties");
    });
  });

  describe("rls generate --split under pg-delta", () => {
    it("writes the per-schema, unnumbered layout without --out, grants included", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd);
      const result = await rlsGenerate(
        [
          "--split",
          "helpers,seeds,indexes,policies,hook",
          "--seeds-out",
          SEEDS,
        ],
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        `wrote ${[
          "supabase/schemas/permdock/helpers.sql",
          SEEDS,
          "supabase/schemas/permdock/indexes.sql",
          "supabase/schemas/public/policies/permdock.sql",
          "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
        ].join(", ")}`,
      );
      expect(
        read(cwd, "supabase/schemas/public/policies/permdock.sql"),
      ).toContain("create policy");
      const hook = read(
        cwd,
        "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      );
      expect(hook).toContain(
        'grant execute on function "permdock".custom_access_token_hook(jsonb) to supabase_auth_admin;',
      );
      expect(hook).not.toContain("supabase db diff");
      expect(read(cwd, "supabase/schemas/permdock/helpers.sql")).toContain(
        'grant execute on function "permdock".permdock_has(text) to authenticated;',
      );
    });

    it("writes the read-only actor guards to permdock/read_only_actors.sql", async () => {
      const cwd = project(
        true,
        ", helpersOnly: true, readOnlyActors: true",
        null,
      );
      pgDelta(cwd);
      mkdirSync(join(cwd, "supabase/schemas/public"), { recursive: true });
      writeFileSync(
        join(cwd, "supabase/schemas/public/notes.sql"),
        "create table public.notes (id uuid primary key);\ncreate policy notes_insert on public.notes for insert to authenticated with check (true);\n",
      );
      const result = await rlsGenerate(
        ["--split", "helpers,seeds", "--seeds-out", SEEDS],
        { cwd },
      );
      expect(result.code).toBe(0);
      const guards = read(
        cwd,
        "supabase/schemas/permdock/read_only_actors.sql",
      );
      expect(guards).toContain(
        'create policy "public_notes_insert_read_only_actors"',
      );
      expect(guards).not.toContain("drop policy");
      expect(read(cwd, "supabase/schemas/permdock/helpers.sql")).not.toContain(
        "_read_only_actors",
      );
    });

    it("writes no drop statement in a declarative file", async () => {
      const cwd = project(
        true,
        ", authorize: 'database', customRoles: true, approvals: true, assignments: { tables: [{ table: 'invitations', scope: 'organization', id: 'organization_id', role: 'role' }] }",
        null,
      );
      pgDelta(cwd);
      const result = await rlsGenerate(
        [
          "--split",
          "helpers,seeds,indexes,policies,hook",
          "--seeds-out",
          SEEDS,
        ],
        { cwd },
      );
      expect(result.code).toBe(0);
      const declarative = [
        "supabase/schemas/permdock/helpers.sql",
        "supabase/schemas/permdock/indexes.sql",
        "supabase/schemas/public/policies/permdock.sql",
        "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      ];
      for (const rel of declarative) {
        expect(read(cwd, rel)).not.toMatch(/^\s*drop /mu);
      }
      const text = declarative.map((rel) => read(cwd, rel)).join("\n");
      expect(text).toMatch(/^create or replace trigger /mu);
      expect(text).not.toMatch(/^create trigger /mu);
      expect(text).toContain("create policy");
      const hook = await hookGenerate([], { cwd });
      expect(hook.code).toBe(0);
      expect(
        read(
          cwd,
          "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
        ),
      ).not.toMatch(/^\s*drop /mu);
    });

    it("--check compares the declarative files and fails after a manual edit", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd);
      const args = [
        "--split",
        "helpers,seeds,indexes,policies,hook",
        "--seeds-out",
        SEEDS,
      ];
      expect((await rlsGenerate(args, { cwd })).code).toBe(0);
      const fresh = await rlsGenerate([...args, "--check"], { cwd });
      expect(fresh.stdout + fresh.stderr).not.toContain("drift");
      expect(fresh.code).toBe(0);
      const file = join(cwd, "supabase/schemas/permdock/helpers.sql");
      writeFileSync(file, `${readFileSync(file, "utf8")}-- hand edit\n`);
      const edited = await rlsGenerate([...args, "--check"], { cwd });
      expect(edited.code).toBe(1);
      expect(edited.stdout + edited.stderr).toContain(
        "supabase/schemas/permdock/helpers.sql",
      );
    });

    it("refuses --grants-out, since pg-delta keeps the grants in each part", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd);
      const split = await rlsGenerate(
        ["--split", "hook", "--grants-out", GRANTS],
        { cwd },
      );
      expect(split.code).toBe(2);
      expect(split.stderr).toContain(
        "rls({ grantsOut }) is for schemas: 'migra': pg-delta keeps the grants in each part",
      );
      const hook = await hookGenerate(["--grants-out", GRANTS], { cwd });
      expect(hook.code).toBe(2);
      expect(hook.stderr).toContain(
        "supabaseHook({ grantsOut }) is for schemas: 'migra': pg-delta keeps the grants in the hook file",
      );
    });

    it("follows declarative_schema_path and takes {part} in an explicit --out", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd, 'declarative_schema_path = "./declarative"\n');
      const moved = await rlsGenerate(["--split", "indexes"], { cwd });
      expect(moved.stdout).toContain(
        "wrote supabase/declarative/permdock/indexes.sql",
      );
      const explicit = await rlsGenerate(["--split", "indexes", "--out", OUT], {
        cwd,
      });
      expect(explicit.stdout).toContain(`wrote ${part("indexes")}`);
      const single = await rlsGenerate(
        ["--split", "indexes", "--out", "rls.sql"],
        { cwd },
      );
      expect(single.code).toBe(2);
      expect(single.stderr).toContain(
        "rls.split needs {part} in rls.out, or no rls.out for pg-delta's per-schema layout (got rls.sql)",
      );
    });

    it("writes supabase hook generate to the per-schema path without --out", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd);
      const result = await hookGenerate([], { cwd });
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        "wrote supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      );
    });

    it("writes the authz receive policy under realtime/ and leaves the hook free of it", async () => {
      const cwd = project(
        true,
        "",
        null,
        "broadcast: { topic: 'better_supabase:authz' }",
      );
      pgDelta(cwd);
      const result = await hookGenerate([], { cwd });
      expect(result.code).toBe(0);
      const hookSql = read(
        cwd,
        "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      );
      expect(hookSql).not.toContain("permdock_authz_version_receive");
      expect(hookSql).not.toContain("to_regclass");
      const receive = read(cwd, "supabase/service/realtime/authz.sql");
      expect(receive).toContain(
        "create policy permdock_authz_version_receive on realtime.messages",
      );
      expect(receive).toContain("unscoped sync");
      expect(receive).not.toContain("do $$");
      expect(result.stdout).toContain("supabase/service/realtime/authz.sql");
    });

    it("keeps the authz receive policy in the hook file with receivePolicy 'declarative'", async () => {
      const cwd = project(
        true,
        "",
        null,
        "broadcast: { topic: 'better_supabase:authz', receivePolicy: 'declarative' }",
      );
      pgDelta(cwd);
      const result = await hookGenerate([], { cwd });
      expect(result.code).toBe(0);
      const hookSql = read(
        cwd,
        "supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      );
      expect(hookSql).toContain(
        "create policy permdock_authz_version_receive on realtime.messages",
      );
      expect(hookSql).not.toContain("to_regclass('realtime.messages')");
      expect(existsSync(join(cwd, "supabase/service/realtime/authz.sql"))).toBe(
        false,
      );
      expect(result.stdout).not.toContain("realtime/authz.sql");
      const check = await hookGenerate(["--check"], { cwd });
      expect(check.code).toBe(0);
    });

    it("writes Realtime and Storage policies as static SQL outside the seeds migration", async () => {
      const cwd = project(
        true,
        `, realtime: { topics: { 'org:{organization}:assets': { read: { key: 'asset.read' } } } }, storage: { buckets: { files: { scope: 'organization', read: { key: 'asset.read' } } } }`,
        null,
      );
      pgDelta(cwd);
      const result = await rlsGenerate(
        ["--split", "helpers,seeds,policies", "--seeds-out", SEEDS],
        { cwd },
      );
      expect(result.code).toBe(0);
      const policies = read(
        cwd,
        "supabase/schemas/public/policies/permdock.sql",
      );
      expect(policies).toContain("create policy");
      expect(policies).not.toContain("realtime");
      expect(policies).not.toContain("storage.objects");
      const seeds = read(cwd, SEEDS);
      expect(seeds.split("\n", 1)[0]).toBe(
        "-- permdock:seeds v1 schema=permdock",
      );
      expect(seeds).not.toContain("to_regclass");
      expect(seeds).not.toContain("realtime");
      expect(seeds).not.toContain("storage.objects");
      const realtime = read(cwd, "supabase/service/realtime/permdock.sql");
      expect(realtime).toContain("unscoped sync");
      expect(realtime).toContain(
        'create policy "permdock_realtime_org_organization_assets_select"',
      );
      expect(realtime).not.toContain("do ");
      expect(realtime).not.toContain("if not exists");
      const storage = read(cwd, "supabase/service/storage/permdock.sql");
      expect(storage).toContain("unscoped sync");
      expect(storage).toContain('on "storage"."objects"');
      expect(storage).not.toContain("do ");
      const checked = await rlsGenerate(
        ["--split", "helpers,seeds,policies", "--seeds-out", SEEDS, "--check"],
        { cwd },
      );
      expect(checked.code).toBe(0);
      const withoutSeeds = await rlsGenerate(["--split", "indexes,policies"], {
        cwd,
      });
      expect(withoutSeeds.code).toBe(0);
      expect(read(cwd, "supabase/service/realtime/permdock.sql")).toContain(
        'on "realtime"."messages"',
      );
      const plain = project(
        true,
        `, realtime: { topics: { 'org:{organization}:assets': { read: { key: 'asset.read' } } } }`,
        "migra",
      );
      const unsplit = await rlsGenerate(["--split", "policies", "--out", OUT], {
        cwd: plain,
      });
      expect(unsplit.code).toBe(0);
      expect(read(plain, part("policies"))).toContain(
        'create policy "permdock_realtime_org_organization_assets_select"\n  on "realtime"."messages"',
      );
    });

    it("needs the seeds part with --seeds-out, since pg-delta rejects rows in a declarative file", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd);
      const inline = await rlsGenerate(["--split", "helpers"], { cwd });
      expect(inline.code).toBe(2);
      expect(inline.stderr).toContain(
        "rls.split with helpers under pg-delta needs the seeds part with rls({ seeds: { out } })",
      );
      const result = await rlsGenerate(["--split", "helpers,seeds"], { cwd });
      expect(result.code).toBe(2);
      expect(result.stderr).toContain(
        "rls.split with seeds under pg-delta needs rls({ seeds: { out } }): pg-delta does not diff the role_permissions rows, so they go in a migration",
      );
    });
  });

  describe("the schema workflow rls generate and supabase hook generate follow", () => {
    it("generates for pg-delta without a config.toml or supabase.schemas", async () => {
      const cwd = project(true, "", null);
      const result = await rlsGenerate(["--split", "indexes"], { cwd });
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(
        "wrote supabase/schemas/permdock/indexes.sql",
      );
      const hook = await hookGenerate([], { cwd });
      expect(hook.stdout).toContain(
        "wrote supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      );
    });

    it("uses migra when config.toml sets enabled = false, and --schemas overrides both", async () => {
      const cwd = project(true, "", null);
      pgDelta(cwd, "", "false");
      const migra = await rlsGenerate(["--split", "indexes"], { cwd });
      expect(migra.code).toBe(2);
      expect(migra.stderr).toContain(
        "rls.split under migra needs {part} in rls.out",
      );
      const hook = await hookGenerate([], { cwd });
      expect(hook.stdout).toContain("wrote supabase/permdock-hook.sql");
      const flagged = await rlsGenerate(
        ["--split", "indexes", "--schemas", "pg-delta"],
        { cwd },
      );
      expect(flagged.code).toBe(0);
      expect(flagged.stdout).toContain(
        "wrote supabase/schemas/permdock/indexes.sql",
      );
      const flaggedHook = await hookGenerate(["--schemas", "pg-delta"], {
        cwd,
      });
      expect(flaggedHook.stdout).toContain(
        "wrote supabase/schemas/permdock/functions/custom_access_token_hook.sql",
      );
    });

    it("writes hand-written migrations with supabase.schemas: 'migrations' and refuses --grants-out there", async () => {
      const cwd = project(true, "", "migrations");
      const MIGRATION =
        "supabase/migrations/20260101000000_permdock_{part}.sql";
      const split = await rlsGenerate(
        ["--split", "helpers,policies", "--out", MIGRATION],
        { cwd },
      );
      expect(split.code).toBe(0);
      expect(read(cwd, MIGRATION.replace("{part}", "helpers"))).toContain(
        'insert into "permdock".role_permissions',
      );
      const refused = await rlsGenerate(
        ["--split", "helpers", "--out", MIGRATION, "--grants-out", GRANTS],
        { cwd },
      );
      expect(refused.code).toBe(2);
      expect(refused.stderr).toContain(
        "a hand-written migration keeps its grants",
      );
      const noPart = await rlsGenerate(
        ["--split", "helpers", "--out", "rls.sql"],
        { cwd },
      );
      expect(noPart.code).toBe(2);
      expect(noPart.stderr).toContain(
        "rls.split needs {part} in rls.out, for example supabase/migrations/",
      );
      const hook = await hookGenerate(["--grants-out", GRANTS], { cwd });
      expect(hook.code).toBe(2);
      expect(hook.stderr).toContain(
        "a hand-written migration keeps its grants",
      );
      const { stdout } = await hookGenerate([], { cwd });
      expect(stdout).toContain("wrote supabase/permdock-hook.sql");
    });

    it("refuses an unknown --schemas value", async () => {
      const cwd = project(true, "", null);
      const rls = await rlsGenerate(
        ["--split", "indexes", "--schemas", "flyway"],
        { cwd },
      );
      expect(rls.code).toBe(2);
      const hook = await hookGenerate(["--schemas", "flyway"], { cwd });
      expect(hook.code).toBe(2);
    });
  });

  describe("supabase hook generate --grants-out under migra", () => {
    it("keeps the grants out of the hook file and checks both", async () => {
      const cwd = project();
      const args = [
        "supabase",
        "hook",
        "generate",
        "--out",
        "hook.sql",
        "--grants-out",
        GRANTS,
      ];
      const result = await hookGenerate(args.slice(3), { cwd });
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(`wrote hook.sql, ${GRANTS}`);
      const hook = read(cwd, "hook.sql");
      expect(hook).not.toMatch(UNDIFFED);
      expect(hook).toContain('"permdock_auth_admin_read_version"');
      await hookGenerate(["--out", "inline.sql"], { cwd });
      const statements = (text: string) =>
        text
          .split("\n")
          .filter((line) => !line.startsWith("--") && line !== "");
      const grants = statements(read(cwd, GRANTS));
      expect(grants.every((line) => UNDIFFED.test(line))).toBe(true);
      expect(
        statements(read(cwd, "inline.sql")).filter(
          (line) => !hook.includes(line),
        ),
      ).toStrictEqual(grants);
      expect(
        (await hookGenerate([...args.slice(3), "--check"], { cwd })).code,
      ).toBe(0);
      writeFileSync(join(cwd, GRANTS), "");
      const drift = await hookGenerate([...args.slice(3), "--check"], { cwd });
      expect(drift.code).toBe(1);
      expect(drift.stdout).toContain(`supabase hook drift: grants: ${GRANTS}`);
    });

    it("keeps the grants in one file without --grants-out", async () => {
      const cwd = project();
      expect((await hookGenerate(["--out", "hook.sql"], { cwd })).code).toBe(0);
      const sql = read(cwd, "hook.sql");
      expect(sql).toContain("to supabase_auth_admin;");
      expect(sql.indexOf("create table if not exists")).toBeLessThan(
        sql.indexOf('"permdock_auth_admin_read_version"'),
      );
    });
  });

  type Finding = { readonly code: string; readonly message: string };

  async function findings(cwd: string, only: string): Promise<Finding[]> {
    const result = await run(["doctor", "--json", "--only", only], { cwd });
    // SAFETY: doctor --json prints a DoctorReport
    return (jsonData(result.stdout) as { findings: Finding[] }).findings;
  }

  function put(cwd: string, file: string, text: string): void {
    mkdirSync(dirname(join(cwd, file)), { recursive: true });
    writeFileSync(join(cwd, file), text);
  }

  describe("doctor on declarative schemas", () => {
    const DIFF = "supabase/migrations/20260101000000_init.sql";
    const LATER = "supabase/migrations/20260301000000_grants.sql";

    it("PD042: a db diff migration creates the hook and no later migration grants it", async () => {
      const cwd = project();
      expect((await generate(cwd)).code).toBe(0);
      expect(await findings(cwd, "PD042")).toStrictEqual([]);
      const hook = read(cwd, part("hook"));
      put(cwd, DIFF, hook);
      rmSync(join(cwd, GRANTS));
      const missing = await findings(cwd, "PD042");
      expect(missing).toHaveLength(1);
      expect(missing[0]?.message).toContain(
        `${DIFF} creates custom_access_token_hook`,
      );
      put(cwd, LATER, "");
      expect(await findings(cwd, "PD042")).toHaveLength(1);
      await hookGenerate(["--out", part("hook"), "--grants-out", LATER], {
        cwd,
      });
      expect(await findings(cwd, "PD042")).toStrictEqual([]);
      put(
        cwd,
        "supabase/migrations/20260401000000_recreate.sql",
        `drop function public.custom_access_token_hook(jsonb);\n${hook}`,
      );
      expect(await findings(cwd, "PD042")).toHaveLength(1);
    });

    it("PD043: schema_paths applies a policy that calls the helpers before the helpers", async () => {
      const cwd = project();
      expect((await generate(cwd)).code).toBe(0);
      put(
        cwd,
        "supabase/schemas/public/060_customers.sql",
        'create policy "staff read" on public.customers for select to authenticated\n  using (organization_id in (select public.member_organization_ids()));\n',
      );
      expect(await findings(cwd, "PD043")).toStrictEqual([]);
      put(
        cwd,
        "supabase/config.toml",
        `[db.migrations]\nschema_paths = [\n  "./schemas/public/*.sql",\n  "./schemas/identity/*.sql",\n]\n\n[auth]\nenabled = true\n`,
      );
      const late = await findings(cwd, "PD043");
      expect(late).toHaveLength(1);
      expect(late[0]?.message).toContain(
        `supabase/schemas/public/060_customers.sql calls the PermDock helpers, but schema_paths applies it before ${part("helpers")}`,
      );
      put(
        cwd,
        "supabase/config.toml",
        `[db.migrations]\nschema_paths = ["./schemas/public/*.sql"]\n`,
      );
      expect((await findings(cwd, "PD043"))[0]?.message).toContain(
        "schema_paths in supabase/config.toml does not list it",
      );
    });

    it("PD068: pg-delta files in a project whose config turns pg-delta off", async () => {
      const cwd = project(true, "", null);
      expect((await rlsGenerate(["--split", "indexes"], { cwd })).code).toBe(0);
      expect(await findings(cwd, "PD068")).toStrictEqual([]);
      put(cwd, "supabase/config.toml", "[auth]\nenabled = true\n");
      expect(await findings(cwd, "PD068")).toStrictEqual([]);
      pgDelta(cwd, "", "false");
      expect(await findings(cwd, "PD068")).toStrictEqual([]);
    });

    it("PD069: schema_paths and numbered parts left from migra under pg-delta", async () => {
      const cwd = project(true, "", null);
      pgDelta(
        cwd,
        '\n[db.migrations]\nschema_paths = ["./schemas/**/*.sql"]\n',
      );
      const leftover = "supabase/schemas/056_permdock_indexes.sql";
      put(cwd, leftover, "-- permdock:indexes v1\n");
      put(cwd, "supabase/schemas/public/060_customers.sql", "-- mine\n");
      const left = await findings(cwd, "PD069");
      expect(left.map((finding) => finding.message)).toStrictEqual([
        "supabase/config.toml sets [db.migrations] schema_paths, which pg-delta does not need: it orders the schema files by their dependencies",
        `${leftover} is SQL in the schema directory; under pg-delta the per-schema layout lives in a schema subdirectory, and a file here is applied as well`,
      ]);
      pgDelta(cwd);
      rmSync(join(cwd, leftover));
      expect(await findings(cwd, "PD069")).toStrictEqual([]);
    });
  });
});
